"""Projet et article sur le controle d'un domaine et la console. S'execute une seule fois."""

from datetime import datetime, timezone
from pathlib import Path

from django.db import migrations

DOSSIER = Path(__file__).resolve().parent.parent / "images"
GH = "https://github.com/mekladeveloppeur/cybershield253"
SITE = "https://cybershield253.onrender.com"
ALT = "La console Cyber Shield 253 dans un terminal, avec son logo et ses sept contrôles"
DATE = datetime(2026, 12, 28, 22, 0, tzinfo=timezone.utc)
PROJET = dict(
    titre="Domaine et console de sécurité", statut="en_cours", outils="Python, DNS, TLS, RDAP", ordre=40,
    resume="Montre ce qu'Internet voit d'une entreprise, et réunit sept contrôles gratuits dans un seul programme.",
    texte="## Ce que fait le projet\n\n"
          f"- La [page Domaine]({SITE}/domaine) donne une note de A à F à une entreprise : e-mails, site web et noms publics.\n"
          f"- La [console]({SITE}/console) réunit sept contrôles dans le terminal, avec des rapports TXT et PDF.\n\n"
          "Tout est gratuit, sans compte et sans clé.\n\n"
          "## Nos limites\n\nLes outils lisent des informations publiques ou vos propres fichiers. Ils n'attaquent rien et ne recherchent pas des personnes.\n\n"
          "## Où en est le projet\n\nLes contrôles ont été essayés sur Internet avec de vrais domaines. Le module Imprimantes n'a pas encore été essayé "
          "sur une imprimante de bureau.\n")
ARTICLE = dict(
    titre="Un escroc peut-il écrire à vos clients avec votre nom ?", categorie="projet",
    resume="Sans SPF et DMARC, un faux e-mail peut sembler venir de votre entreprise. Vérifiez votre domaine en 30 secondes.",
    texte="## Le risque\n\nUn client reçoit un e-mail de votre comptable : « Notre compte bancaire a changé ». L'adresse semble être la vôtre. "
          "Il paie, mais l'argent part chez un escroc.\n\n"
          "Ce faux e-mail est plus facile à envoyer quand un nom de domaine n'est pas protégé.\n\n"
          "## Les trois protections\n\n- **SPF** dit quels serveurs peuvent envoyer vos e-mails.\n"
          "- **DKIM** signe vos e-mails.\n- **DMARC** demande de bloquer ceux qui ne respectent pas ces règles.\n\n"
          "Elles se règlent chez votre hébergeur, sans rien acheter.\n\n"
          f"## Vérifier votre entreprise\n\nÉcrivez votre nom de domaine sur la [page Domaine]({SITE}/domaine). Vous recevez une note de A à F et la "
          "liste de ce qu'il faut corriger. L'outil lit seulement des informations publiques et efface le résultat après 10 minutes.\n\n"
          f"## Pour aller plus loin\n\nNotre [console]({SITE}/console) contrôle aussi un lien suspect, un mot de passe fuité, un fichier reçu par e-mail "
          "ou les imprimantes du bureau. Elle fonctionne dans un terminal, sur Linux, Mac et Windows.\n\n"
          "Une bonne note ne garantit pas l'absence de faille : c'est un premier contrôle.\n")


def ajouter(apps, schema_editor):
    Image, Article, Projet = (apps.get_model("contenu", m) for m in ("Image", "Article", "Projet"))
    donnees = (DOSSIER / "terminal.webp").read_bytes()
    for modele, slug, champs in ((Projet, "domaine-et-console", {**PROJET, "demo_url": f"{SITE}/domaine"}),
                                 (Article, "un-escroc-peut-il-ecrire-avec-votre-nom", ARTICLE)):
        if not modele.objects.filter(slug=slug).exists():
            image = Image.objects.create(donnees=donnees, largeur=1264, hauteur=712)
            modele.objects.create(slug=slug, publie=True, date=DATE, code_url=GH, image=image, image_alt=ALT, **champs)


class Migration(migrations.Migration):
    dependencies = [("contenu", "0005_imprimantes")]
    operations = [migrations.RunPython(ajouter, migrations.RunPython.noop)]
