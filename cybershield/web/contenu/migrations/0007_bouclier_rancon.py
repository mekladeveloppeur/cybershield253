"""Projet et article sur Bouclier Rancon. S'execute une seule fois."""

from datetime import datetime, timezone
from pathlib import Path

from django.db import migrations

DOSSIER = Path(__file__).resolve().parent.parent / "images"
GH = "https://github.com/mekladeveloppeur/cybershield253"
SITE = "https://cybershield253.onrender.com"
INTERPOL = "https://www.interpol.int/News-and-Events/News/2026/INTERPOL-report-finds-AI-linked-to-more-than-half-of-cybercrime-in-Africa"
ALT = "Dessin d'un PC attaqué : un piège a été touché et l'écran affiche une alerte rouge"
DATE = datetime(2026, 12, 28, 23, 0, tzinfo=timezone.utc)
PROJET = dict(
    titre="Bouclier Rançon", statut="en_cours", outils="Python, SHA-256", ordre=50,
    resume="Des fichiers pièges, une alerte et une sauvegarde testée, pour repartir après un rançongiciel.",
    texte="## Ce que fait le projet\n\n"
          "- Il pose des **fichiers pièges** que personne ne doit toucher.\n"
          "- Il **surveille** un dossier et alerte si un piège change ou si des fichiers deviennent illisibles.\n"
          "- Il **sauvegarde**, puis restaure vraiment la copie pour vérifier qu'elle est bonne.\n\n"
          f"La [page Bouclier Rançon]({SITE}/bouclier-rancon) l'explique en vidéo.\n\n"
          "## Nos limites\n\nIl donne l'alerte, mais il n'arrête pas l'attaque et ne remplace pas un antivirus.\n\n"
          "## Où en est le projet\n\nLa démo a été essayée sous Linux, avec de faux fichiers. La version Windows est en préparation.\n")
ARTICLE = dict(
    titre="Si on vous attaque cette nuit, pouvez-vous travailler demain ?", categorie="projet",
    resume="Un rançongiciel bloque tous les fichiers d'une entreprise. Trois gestes simples aident à repartir.",
    texte="## Le risque\n\nUn matin, les factures, les clients et la paie ne s'ouvrent plus. Un message demande de l'argent. "
          "C'est un **rançongiciel**.\n\n"
          f"En Afrique de l'Est, [INTERPOL signale]({INTERPOL}) des rançongiciels qui visent les infrastructures.\n\n"
          "## Trois gestes utiles\n\n"
          "1. **Garder une copie débranchée.** Un disque toujours branché peut être bloqué lui aussi.\n"
          "2. **Tester cette copie.** Une sauvegarde jamais essayée peut être vide ou abîmée.\n"
          "3. **Savoir qui appeler.** Coupez le réseau du PC, ne l'éteignez pas et prévenez l'informaticien.\n\n"
          "## Notre outil\n\n**Bouclier Rançon** pose des fichiers pièges, donne l'alerte et vérifie que la sauvegarde marche. "
          "Dans notre démo, l'alerte arrive en une seconde environ et les 120 faux documents sont retrouvés. "
          "Une vraie attaque peut aller plus vite.\n\n"
          f"[Voir la vidéo et essayer la démo]({SITE}/bouclier-rancon).\n\n"
          "Il n'arrête pas une attaque et ne remplace pas un antivirus. La version Windows est en préparation.\n")


def ajouter(apps, schema_editor):
    Image, Article, Projet = (apps.get_model("contenu", m) for m in ("Image", "Article", "Projet"))
    ancien = Projet.objects.filter(slug="domaine-et-console").first()        # la 0.12.0 annoncait sept controles
    if ancien:
        ancien.resume, ancien.texte = (t.replace("sept contrôles", "huit contrôles") for t in (ancien.resume, ancien.texte))
        ancien.save(update_fields=["resume", "texte"])
    donnees = (DOSSIER / "rancon.webp").read_bytes()
    for modele, slug, champs in ((Projet, "bouclier-rancon", {**PROJET, "demo_url": f"{SITE}/bouclier-rancon"}),
                                 (Article, "si-on-vous-attaque-cette-nuit", ARTICLE)):
        if not modele.objects.filter(slug=slug).exists():
            image = Image.objects.create(donnees=donnees, largeur=1264, hauteur=712)
            modele.objects.create(slug=slug, publie=True, date=DATE, code_url=GH, image=image, image_alt=ALT, **champs)


class Migration(migrations.Migration):
    dependencies = [("contenu", "0006_domaine_et_console")]
    operations = [migrations.RunPython(ajouter, migrations.RunPython.noop)]
