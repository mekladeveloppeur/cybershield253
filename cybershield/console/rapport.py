"""
Cyber Shield 253 - Console
Fichier : rapport.py

Resultat commun a tous les modules, avec export TXT et PDF sans bibliotheque a installer.
"""

from __future__ import annotations

import re
import textwrap
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from cybershield import __version__

NIVEAUX = {"ELEVEE": "Élevée", "MOYENNE": "Moyenne", "FAIBLE": "Faible", "BON": "Bon", "VERIFIER": "À vérifier"}


def propre(texte, taille: int = 300) -> str:
    """Un texte venu d'Internet ou d'un fichier peut contenir des commandes de terminal : on les enleve."""
    return re.sub(r"\s+", " ", "".join(c if c.isprintable() else " " for c in str(texte))).strip()[:taille]


@dataclass
class Rapport:
    module: str
    cible: str
    resume: str = ""
    niveau: str = ""                                          # couleur du resume : A a F, ou un niveau
    infos: list[tuple[str, str]] = field(default_factory=list)
    lignes: list[tuple[str, str, str]] = field(default_factory=list)      # niveau, constat, que faire
    avis: str = ""
    date: str = field(default_factory=lambda: datetime.now().strftime("%Y-%m-%d %H:%M"))

    def info(self, nom: str, valeur) -> None:
        if valeur not in (None, "", []):
            self.infos.append((nom, propre(valeur)))

    def ajoute(self, niveau: str, constat: str, action: str = "") -> None:
        self.lignes.append((niveau, propre(constat), propre(action)))

    def texte(self) -> list[tuple[str, str]]:
        """Lignes (style, texte) communes aux exports TXT et PDF."""
        sortie = [("titre", "Cyber Shield 253"), ("sous", f"{self.module} : {propre(self.cible)}"), ("normal", f"{self.date}, version {__version__}"), ("normal", "")]
        if self.resume:
            sortie += [("fort", self.resume), ("normal", "")]
        for nom, valeur in self.infos:
            sortie.append(("normal", f"{nom} : {valeur}"))
        if self.infos:
            sortie.append(("normal", ""))
        for niveau, constat, action in self.lignes:
            sortie.append(("fort", f"{NIVEAUX[niveau]} - {constat}"))
            if action:
                sortie.append(("normal", f"   À faire : {action}"))
        if self.avis:
            sortie += [("normal", ""), ("petit", self.avis)]
        return sortie


def en_txt(r: Rapport) -> str:
    lignes = []
    for _, texte in r.texte():
        lignes += textwrap.wrap(texte, 90, subsequent_indent="   ") or [""]
    return "\n".join(lignes) + "\n"


STYLES = {"titre": ("F2", 20, 26), "sous": ("F2", 13, 20), "fort": ("F2", 11, 16), "normal": ("F1", 11, 16), "petit": ("F1", 9, 13)}


def en_pdf(r: Rapport) -> bytes:
    """PDF A4 simple, avec les polices standard Helvetica."""
    pages, page, y = [], [], 790
    for style, texte in r.texte():
        police, taille, saut = STYLES[style]
        for morceau in textwrap.wrap(texte, int(980 / taille), subsequent_indent="   ") or [""]:
            if y < 60:
                pages.append(page)
                page, y = [], 790
            brut = morceau.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)").encode("cp1252", "replace")
            page.append(b"BT /%s %d Tf 50 %d Td (" % (police.encode(), taille, y) + brut + b") Tj ET")
            y -= saut
    pages.append(page)
    objets = [b"<< /Type /Catalog /Pages 2 0 R >>", b"",
              b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
              b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>"]
    enfants = []
    for contenu in pages:
        flux = b"\n".join(contenu)
        objets.append(b"<< /Length %d >>\nstream\n" % len(flux) + flux + b"\nendstream")
        objets.append(b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents %d 0 R >>" % len(objets))
        enfants.append(b"%d 0 R" % len(objets))
    objets[1] = b"<< /Type /Pages /Kids [" + b" ".join(enfants) + b"] /Count %d >>" % len(enfants)
    sortie, places = b"%PDF-1.4\n", []
    for i, objet in enumerate(objets, 1):
        places.append(len(sortie))
        sortie += b"%d 0 obj\n" % i + objet + b"\nendobj\n"
    debut = len(sortie)
    sortie += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objets) + 1) + b"".join(b"%010d 00000 n \n" % p for p in places)
    return sortie + b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objets) + 1, debut)


def enregistrer(r: Rapport, genre: str, dossier: Path | None = None) -> Path:
    dossier = dossier or Path.home() / "cybershield-rapports"
    dossier.mkdir(parents=True, exist_ok=True)
    simple = unicodedata.normalize("NFKD", f"{r.module}-{r.cible}".lower()).encode("ascii", "ignore").decode()
    nom = re.sub(r"[^a-z0-9]+", "-", simple).strip("-")[:60]
    chemin = dossier / f"{nom}_{datetime.now():%Y%m%d-%H%M%S}.{genre}"
    chemin.write_bytes(en_pdf(r) if genre == "pdf" else en_txt(r).encode("utf-8"))
    return chemin
