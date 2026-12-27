"""
Veille : propose des BROUILLONS a partir de sources officielles.
Seuls le titre, la date et le lien sont repris. Rien n'est publie automatiquement :
le resume et l'analyse doivent etre ecrits par l'auteur du site.
"""

import json
import re
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime

import requests
from defusedxml import ElementTree

from .models import Article

CERT_FR = "https://cert.cyber.gouv.fr/alerte/feed/"
CISA_KEV = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"   # depot officiel de la CISA
TAILLE_MAX, PAR_SOURCE, JOURS = 8 * 1024 * 1024, 8, 30
A_ECRIRE = "À écrire : ce qui se passe, qui est concerné à Djibouti, et quoi faire."
PLAN = ("## Ce qui se passe\n\n\n## Suis-je concerné ?\n\n\n## Quoi faire\n\n- \n\n## Côté SOC : comment le détecter\n\n")


def telecharger(url: str) -> bytes:
    with requests.get(url, timeout=15, stream=True, headers={"User-Agent": "CyberShield253"}) as reponse:
        reponse.raise_for_status()
        contenu = b""
        for bloc in reponse.iter_content(65536):
            contenu += bloc
            if len(contenu) > TAILLE_MAX:
                raise ValueError("réponse trop volumineuse")
    return contenu


def lire_cert_fr(donnees: bytes):
    for item in ElementTree.fromstring(donnees).iter("item"):
        lien, titre = (item.findtext("link") or "").strip(), (item.findtext("title") or "").strip()
        if titre and lien.startswith("https://"):
            try:
                quand = parsedate_to_datetime(item.findtext("pubDate") or "")
                quand = quand if quand.tzinfo else quand.replace(tzinfo=timezone.utc)
            except (TypeError, ValueError):
                quand = datetime.now(timezone.utc)
            # "[MàJ] Vulnérabilité dans X (05 novembre 2026)" -> "Vulnérabilité dans X"
            yield re.sub(r"^\[m[àa]j\]\s*|\s*\(\d{1,2}(?:er)? \w+ \d{4}\)$", "", titre, flags=re.I), lien, quand


def lire_cisa(donnees: bytes):
    for faille in json.loads(donnees).get("vulnerabilities", []):
        cve = str(faille.get("cveID", ""))
        if cve.startswith("CVE-"):
            quand = datetime.fromisoformat(faille["dateAdded"]).replace(tzinfo=timezone.utc)
            marque, produit = str(faille.get("vendorProject", "")), str(faille.get("product", ""))
            nom = produit if produit.lower().startswith(marque.lower()) else f"{marque} {produit}"
            yield (f"{cve} exploitée : {nom}".strip(),
                   f"https://nvd.nist.gov/vuln/detail/{cve}", quand)


SOURCES = [("CERT-FR", CERT_FR, lire_cert_fr), ("CISA KEV", CISA_KEV, lire_cisa)]


def importer() -> tuple[int, list[str]]:
    ajoutes, erreurs = 0, []
    limite = datetime.now(timezone.utc) - timedelta(days=JOURS)
    for nom, url, lire in SOURCES:
        try:
            elements = sorted((e for e in lire(telecharger(url)) if e[2] >= limite), key=lambda e: e[2], reverse=True)
        except Exception as erreur:
            erreurs.append(f"{nom} : source injoignable ou illisible ({type(erreur).__name__}).")
            continue
        for titre, lien, quand in elements[:PAR_SOURCE]:
            if not Article.objects.filter(source_url=lien).exists():
                Article.objects.create(titre=titre[:140], categorie=Article.Categorie.ALERTE, resume=A_ECRIRE,
                                       texte=PLAN, source_nom=nom, source_url=lien[:400], publie=False)
                ajoutes += 1
    return ajoutes, erreurs
