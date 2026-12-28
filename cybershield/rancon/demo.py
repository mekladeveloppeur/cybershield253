"""
Cyber Shield 253 - Bouclier Rancon
Fichier : demo.py

Fausse entreprise et fausse attaque. La simulation ne recoit aucun chemin de l'utilisateur : elle travaille seulement sur les
fichiers qu'elle vient de creer, et verifie leur empreinte avant d'y toucher. Elle ecrit des octets au hasard, rien de plus.
"""

from __future__ import annotations

import io
import os
import random
import tempfile
import threading
import time
import zipfile
from pathlib import Path

from cybershield.console.rapport import Rapport, en_pdf
from .coeur import empreinte

CLIENTS = ("Magasin du Port", "Garage Etoile", "Epicerie Corail", "Bureau Horizon", "Atelier Palmier", "Transport Acacia")
FIN = ".BLOQUE-DEMO"


def _docx(texte: str) -> bytes:
    s = io.BytesIO()
    with zipfile.ZipFile(s, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>')
        z.writestr("_rels/.rels", '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>')
        z.writestr("word/document.xml", f'<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>{texte}</w:t></w:r></w:p></w:body></w:document>')
    return s.getvalue()


def creer(parent: Path | None = None) -> tuple[Path, dict[str, str]]:
    """Cree 120 faux documents dans un dossier neuf. Rend le dossier et l'empreinte de chaque fichier."""
    racine = Path(tempfile.mkdtemp(prefix="cybershield-demo-", dir=parent))
    entreprise = racine / "Entreprise-Exemple"
    for i in range(1, 31):
        client = CLIENTS[i % len(CLIENTS)]
        facture = Rapport("Facture inventée", f"n° {i:03}", resume=f"Client : {client}", date="2026-12-29")
        facture.info("Montant", f"{i * 12500} FDJ")
        for nom, contenu in ((f"Factures/facture-{i:03}.pdf", en_pdf(facture)),
                             (f"Clients/contrat-{i:03}.docx", _docx(f"Contrat inventé avec {client}")),
                             (f"Paie/paie-{i:03}.csv", f"employe;salaire\nEmploye {i};{90000 + i * 1000}\n".encode() * 20),
                             (f"Stock/stock-{i:03}.txt", f"Produit {i} : {i * 7} cartons\n".encode() * 30)):
            chemin = entreprise / nom
            chemin.parent.mkdir(parents=True, exist_ok=True)
            chemin.write_bytes(contenu)
    return entreprise, {str(p.relative_to(entreprise)): empreinte(p) for p in entreprise.rglob("*") if p.is_file()}


class Simulation(threading.Thread):
    def __init__(self, entreprise: Path, connus: dict[str, str], pause: float = 0.12):
        super().__init__(daemon=True)
        if not entreprise.parent.name.startswith("cybershield-demo-"):
            raise ValueError("La simulation marche seulement dans son dossier de démo.")
        self.entreprise, self.connus, self.pause = entreprise, connus, pause
        self.stop, self.touches, self.debut = threading.Event(), [], 0.0

    def run(self) -> None:
        self.debut = time.monotonic()
        ordre = list(self.connus)
        random.shuffle(ordre)                                     # un vrai programme ne suit pas toujours l'alphabet
        for nom in ordre:
            if self.stop.wait(self.pause):
                return
            chemin = self.entreprise / nom
            try:
                if chemin.is_symlink() or empreinte(chemin) != self.connus[nom]:
                    continue
                chemin.write_bytes(os.urandom(chemin.stat().st_size))
                chemin.rename(chemin.with_name(chemin.name + FIN))
            except OSError:
                continue
            self.touches.append(nom)
