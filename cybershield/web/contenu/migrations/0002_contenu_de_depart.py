"""Premiers projets et articles. S'execute une seule fois : ce qui est supprime ensuite ne revient pas."""

from datetime import datetime, timezone

from django.db import migrations

GH = "https://github.com/mekladeveloppeur/cybershield253"
SITE = "https://cybershield253.onrender.com"
PROJETS = [
    ("audit-de-projet-logiciel", "Audit de projet logiciel", "disponible", "Python, OSV.dev, SBOM CycloneDX",
     "Trouve les failles connues dans les dépendances d'un projet et les secrets oubliés dans son code, puis donne une note "
     "de A à F.", GH, SITE + "/audit/",
     "## Ce que fait l'outil\n\n- Il compare chaque dépendance Python, JavaScript et PHP à la base OSV.dev.\n"
     "- Il cherche les clés, les jetons et les mots de passe oubliés, et les masque dans le rapport.\n"
     "- Il exporte la liste des composants au format SBOM CycloneDX.\n\n"
     "Le code envoyé n'est jamais exécuté. Il est supprimé dès la fin de l'audit.\n"),
    ("protection-des-donnees-de-carte", "Protection des données de carte bancaire", "disponible",
     "Python, Wazuh, PostgreSQL, MySQL, MariaDB",
     "Cherche les numéros de carte et les CVV conservés par erreur, et signale les lectures massives et les exports de bases.",
     GH, SITE + "/cartes",
     "## Ce que fait l'outil\n\n- Il cherche les numéros de carte et les CVV dans les journaux, les PDF, les fichiers Excel et les bases.\n"
     "- Il produit une copie masquée des journaux.\n"
     "- Il signale la lecture massive d'une table sensible et les exports, surtout la nuit.\n"
     "- Il envoie ses alertes à Wazuh.\n\n"
     "Sur le site, l'analyse se fait dans le navigateur : rien n'est envoyé.\n"),
]
ARTICLES = [
    ("plateforme-actualites-et-console-soc", "Cyber Shield 253 devient une plateforme complète", "projet",
     datetime(2026, 12, 26, 22, 30, tzinfo=timezone.utc),
     "Le site publie maintenant des actualités et des projets, et reçoit les alertes de Wazuh et de Splunk.",
     "## Ce qui change\n\n- Une page **Actualités** pour la veille, les alertes et les guides.\n"
     "- Une page **Projets** pour suivre les travaux SOC et cybersécurité.\n"
     "- Une **console SOC** privée, qui reçoit les alertes de Wazuh, de Splunk et d'autres outils.\n\n"
     "L'audit de projet et la recherche de données de carte restent disponibles.\n"),
    ("regles-wazuh-donnees-de-carte", "Les règles Wazuh sur les données de carte sont validées", "projet",
     datetime(2026, 12, 26, 22, 0, tzinfo=timezone.utc),
     "Neuf essais sur neuf réussis sur Wazuh 4.7.5, puis sept alertes sur sept reçues de bout en bout avec des données d'exemple.",
     "## Ce que les règles détectent\n\n- Un CVV ou une piste magnétique conservés dans un journal\n"
     "- Un numéro de carte écrit en clair\n- La lecture massive d'une table sensible\n"
     "- Un export de base, avec une gravité plus élevée la nuit\n\n## Comment elles ont été testées\n\n"
     "Les essais ont été faits le 27 décembre 2026 sur un serveur Wazuh 4.7.5, avec des numéros de carte de test. "
     "Aucune vraie donnée bancaire n'a été utilisée.\n\n"
     "Les règles et le script de test sont dans le [dépôt GitHub](https://github.com/mekladeveloppeur/cybershield253).\n"),
]


def ajouter(apps, schema_editor):
    Projet, Article = apps.get_model("contenu", "Projet"), apps.get_model("contenu", "Article")
    for ordre, (slug, titre, statut, outils, resume, code, demo, texte) in enumerate(PROJETS, 1):
        Projet.objects.get_or_create(slug=slug, defaults=dict(
            titre=titre, statut=statut, outils=outils, resume=resume, code_url=code, demo_url=demo, texte=texte,
            publie=True, ordre=ordre * 10, date=datetime(2026, 12, 26, 22, 0, tzinfo=timezone.utc)))
    for slug, titre, categorie, date, resume, texte in ARTICLES:
        Article.objects.get_or_create(slug=slug, defaults=dict(titre=titre, categorie=categorie, date=date, resume=resume,
                                                               texte=texte, publie=True))


class Migration(migrations.Migration):
    dependencies = [("contenu", "0001_initial")]
    operations = [migrations.RunPython(ajouter, migrations.RunPython.noop)]
