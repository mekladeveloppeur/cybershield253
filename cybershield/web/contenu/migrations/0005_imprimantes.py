"""Projet et article sur le controle des imprimantes. S'execute une seule fois."""

from datetime import datetime, timezone
from pathlib import Path

from django.db import migrations

DOSSIER = Path(__file__).resolve().parent.parent / "images"
GH = "https://github.com/mekladeveloppeur/cybershield253"
OUTIL = "https://cybershield253.onrender.com/imprimantes"
ALT = "Rapport d'exemple sur une imprimante fictive : note F et points à corriger"
DATE = datetime(2026, 12, 27, 20, 0, tzinfo=timezone.utc)
PROJET = dict(
    titre="Contrôle des imprimantes", statut="en_cours", outils="Python, SNMP, IPP, TLS", ordre=30,
    resume="Trouve les imprimantes d'un réseau, note leur configuration de A à F et dit quoi corriger.",
    texte="## Ce que fait le programme\n\n- Il trouve les imprimantes du réseau et lit leur modèle.\n"
          "- Il repère les services dangereux : Telnet, FTP, SNMP « public », page d'administration sans HTTPS.\n"
          "- Il produit un rapport en français avec les corrections à faire.\n\n"
          "Il lit seulement. Il n'essaie aucun mot de passe et n'imprime rien.\n\n"
          "## Où en est le projet\n\nC'est un prototype. Il a été essayé avec de vrais logiciels d'impression et SNMP, "
          "en laboratoire. Les essais sur des imprimantes de bureau commencent.\n")
ARTICLE = dict(
    titre="Votre imprimante peut ouvrir la porte à un attaquant", categorie="projet",
    resume="Une imprimante de bureau est un ordinateur connecté au réseau. Notre nouveau programme vérifie si elle est bien réglée.",
    texte="## Pourquoi s'en occuper\n\nUne imprimante reçoit des contrats, des factures et des pièces d'identité. Elle connaît parfois "
          "le mot de passe d'un dossier partagé ou d'une messagerie. Pourtant, on la contrôle rarement.\n\n"
          "## Les erreurs fréquentes\n\n- Le mot de passe d'usine n'a jamais été changé.\n"
          "- Le logiciel interne n'est pas à jour.\n- Telnet ou FTP est resté ouvert.\n"
          "- La page d'administration s'ouvre sans chiffrement.\n\n"
          "Le mot de passe d'usine est un vrai problème. En 2025, Rapid7 a montré que sur de nombreux modèles Brother, "
          "il se calcule à partir du numéro de série (CVE-2024-51978).\n\n"
          f"## Notre programme\n\nIl se télécharge sur la [page Imprimantes]({OUTIL}). Il tourne sur un ordinateur du bureau, trouve les "
          "imprimantes, donne une note de A à F et dit quoi corriger. Le rapport reste sur cet ordinateur.\n\n"
          "Il lit seulement : aucun mot de passe essayé, aucune page imprimée, aucun réglage changé.\n\n"
          "## Avant de commencer\n\nContrôlez seulement votre réseau, ou celui d'une entreprise qui a donné son accord écrit.\n\n"
          "Le programme est un prototype. Il a été essayé en laboratoire, et les essais sur des imprimantes de bureau commencent.\n",
    source_nom="Rapid7", source_url="https://www.rapid7.com/blog/post/multiple-brother-devices-multiple-vulnerabilities-fixed/")


def ajouter(apps, schema_editor):
    Image, Article, Projet = (apps.get_model("contenu", m) for m in ("Image", "Article", "Projet"))
    donnees = (DOSSIER / "imprimantes.webp").read_bytes()
    for modele, slug, champs in ((Projet, "controle-des-imprimantes", {**PROJET, "demo_url": OUTIL}),
                                 (Article, "votre-imprimante-peut-ouvrir-la-porte", ARTICLE)):
        if not modele.objects.filter(slug=slug).exists():
            image = Image.objects.create(donnees=donnees, largeur=1264, hauteur=712)
            modele.objects.create(slug=slug, publie=True, date=DATE, code_url=GH, image=image, image_alt=ALT, **champs)


class Migration(migrations.Migration):
    dependencies = [("contenu", "0004_images_de_depart")]
    operations = [migrations.RunPython(ajouter, migrations.RunPython.noop)]
