"""Ajoute une image et un lien GitHub aux contenus de depart, sans toucher a ce qui a deja ete complete a la main."""

from pathlib import Path

from django.db import migrations

DOSSIER = Path(__file__).resolve().parent.parent / "images"
GH = "https://github.com/mekladeveloppeur/cybershield253"
IMAGES = [
    ("Projet", "audit-de-projet-logiciel", "audit", "Rapport d'audit du projet de démonstration : note F et 155 vulnérabilités"),
    ("Projet", "protection-des-donnees-de-carte", "cartes", "Résultat de l'outil : deux numéros de carte de test et deux CVV trouvés"),
    ("Article", "plateforme-actualites-et-console-soc", "console", "Console SOC avec des alertes d'exemple triées par gravité"),
    ("Article", "regles-wazuh-donnees-de-carte", "alerte", "Fiche d'une alerte d'exemple : lecture massive d'une table sensible pendant la nuit"),
]


def ajouter(apps, schema_editor):
    Image, Article, Membre = (apps.get_model("contenu", m) for m in ("Image", "Article", "Membre"))
    for modele, slug, fichier, alt in IMAGES:
        element = apps.get_model("contenu", modele).objects.filter(slug=slug, image__isnull=True).first()
        if element:
            donnees = (DOSSIER / f"{fichier}.webp").read_bytes()
            largeur, hauteur = TAILLES[fichier]
            element.image = Image.objects.create(donnees=donnees, largeur=largeur, hauteur=hauteur)
            element.image_alt = alt
            element.save()
            if modele == "Article" and not element.code_url:
                Article.objects.filter(pk=element.pk).update(code_url=GH)
    if not Membre.objects.exists():
        Membre.objects.create(nom="Abdoulkader Abdila Mohamed", role="Chef d'équipe, SOC niveau 2", publie=True, ordre=10,
                              presentation="Enquêtes sur les alertes, règles de détection Wazuh et développement de la plateforme.",
                              github_url="https://github.com/mekladeveloppeur",
                              linkedin_url="https://www.linkedin.com/in/abdoulkader-abdila-mohamed-729069217/")


TAILLES = {"audit": (1264, 712), "cartes": (1481, 833), "console": (1481, 833), "alerte": (1481, 833)}


class Migration(migrations.Migration):
    dependencies = [("contenu", "0003_equipe_et_liens")]
    operations = [migrations.RunPython(ajouter, migrations.RunPython.noop)]
