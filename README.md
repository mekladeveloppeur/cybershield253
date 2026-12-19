<div align="center">

# 🛡️ Cyber Shield 253

### Plateforme souveraine d'audit de sécurité pour les organisations djiboutiennes

**Module 1 : Supply Chain Audit**: vulnérabilités des dépendances, secrets exposés, bibliothèques obsolètes, SBOM CycloneDX

![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![Licence](https://img.shields.io/badge/licence-MIT-green)
![SBOM](https://img.shields.io/badge/SBOM-CycloneDX%201.5-blue)
![Vulnérabilités](https://img.shields.io/badge/base-OSV.dev-orange)
![CI](https://github.com/mekladeveloppeur/cybershield253/actions/workflows/ci.yml/badge.svg)

</div>

---

## Le problème

Les applications des administrations, banques, opérateurs et startups de Djibouti reposent
sur des centaines de composants open source (Python, JavaScript, PHP/Laravel), souvent
**sans inventaire ni suivi des vulnérabilités**. Une seule dépendance vulnérable
ou une clé d'accès oubliée dans le code suffit à compromettre un service en ligne. Les attaques de type Log4Shell et les paquets malveillants publiés sur npm et PyPI en sont la preuve.

Les outils commerciaux d'analyse de composants sont coûteux, en anglais et hébergés à l'étranger.

## La solution

**Cyber Shield 253** audite un projet logiciel en une commande et produit un rapport
clair en français, avec une note de A à F et un plan de correction priorisé.

| Contrôle | Détail |
|---|---|
| 📦 **Inventaire** | Détection automatique des dépendances : `requirements.txt`, `Pipfile.lock`, `poetry.lock`, `package-lock.json`, `package.json`, `composer.lock` |
| 🚨 **Vulnérabilités** | Correspondance avec la base ouverte [OSV.dev](https://osv.dev) (CVE, GHSA, PYSEC), score CVSS v3 calculé, version corrective indiquée |
| 🔑 **Secrets** | 15 règles : clés AWS, jetons GitHub/GitLab/Slack/Telegram, clés Stripe et d'IA, clés privées, JWT, chaînes de connexion, mots de passe en clair (filtre d'entropie anti-faux positifs) |
| 🕰️ **Obsolescence** | Comparaison avec la dernière version stable sur PyPI, npm et Packagist |
| 📋 **SBOM** | Nomenclature logicielle **CycloneDX 1.5** avec identifiants purl et vulnérabilités |
| 📊 **Rapports** | HTML (imprimable en PDF), JSON, CSV (Excel), SBOM |
| ⚙️ **CI/CD** | Option `--fail-on` pour bloquer un déploiement en cas de faille critique |

### Confidentialité par conception

L'analyse s'exécute **sur la machine de l'organisation**. Seuls les noms et versions des
paquets sont envoyés aux bases publiques : **le code source ne quitte jamais l'infrastructure**.
Les secrets détectés sont **masqués** dans tous les rapports. Le mode `--offline` fonctionne
sans aucun accès réseau.

---

## Installation

```bash
git clone https://github.com/mekladeveloppeur/cybershield253.git
cd cybershield253
python3 -m venv venv && source venv/bin/activate
pip install -e .
```

Prérequis : Python 3.11 ou plus récent (Linux, macOS ou Windows).

## Utilisation

```bash
# Audit complet d'un projet
cybershield scan /chemin/vers/projet

# Essai immédiat sur le projet de démonstration volontairement vulnérable
cybershield scan examples/projet-demo-vulnerable

# Choisir le dossier et les formats de sortie
cybershield scan . -o rapports --format html,sbom

# Sans réseau : inventaire, secrets et SBOM uniquement
cybershield scan . --offline

# Dans un pipeline CI/CD : code retour 1 si un constat est de gravité élevée ou plus
cybershield scan . --fail-on elevee
```

Sans installation : `python -m cybershield scan <dossier>`.

### Résultats produits

```
cybershield-rapports/
├── <projet>_rapport.html     ← rapport visuel (note A-F, recommandations, tableaux)
├── <projet>_rapport.json     ← données complètes, pour intégration SIEM/SOC
├── <projet>_constats.csv     ← constats pour Excel
└── <projet>_sbom.cdx.json    ← SBOM CycloneDX 1.5
```

### Intégration GitHub Actions

```yaml
- run: pip install git+https://github.com/mekladeveloppeur/cybershield253.git
- run: cybershield scan . --fail-on critique
```

## 🌐 Interface web : accès de test en ligne

Une interface web permet d'auditer un projet **sans rien installer** : on colle l'adresse d'un
dépôt GitHub/GitLab public, on envoie une archive ZIP ou de simples fichiers de dépendances, et le
rapport s'affiche en quelques secondes (téléchargeable en JSON, SBOM CycloneDX et PDF).

```bash
pip install -e ".[web]"
cybershield-web                      # puis ouvrir http://127.0.0.1:8080
```

Mesures de sécurité de l'interface : code jamais exécuté et supprimé après l'audit, protection
contre les archives piégées (zip-slip, zip-bomb, liens symboliques), dépôts publics uniquement par
HTTPS avec clone superficiel et délai maximal, taille limitée (25 Mo envoyés, 150 Mo décompressés),
limitation à 15 audits par heure et par adresse IP, en-têtes de sécurité HTTP (CSP, HSTS,
X-Frame-Options), rapports effacés après 24 h, conteneur exécuté sans privilèges root.

### Déploiement 24h/24 (Docker)

```bash
docker build -t cybershield253 .
docker run -d -p 8080:8080 --restart unless-stopped cybershield253
```

Déploiement gratuit sur [Render](https://render.com) : *New → Blueprint* → choisir ce dépôt
(le fichier `render.yaml` configure tout).

---

## Architecture

```mermaid
flowchart LR
    P[Projet a auditer] --> PA[parsers.py<br/>inventaire]
    P --> SS[secret_scanner.py<br/>secrets]
    PA --> OSV[osv_client.py<br/>CVE via OSV.dev]
    PA --> OUT[outdated.py<br/>PyPI / npm / Packagist]
    PA --> SB[sbom.py<br/>CycloneDX 1.5]
    OSV --> AU[audit.py<br/>score A-F]
    OUT --> AU
    SS --> AU
    SB --> AU
    AU --> R[report.py<br/>HTML / JSON / CSV / SBOM]
```

| Fichier | Rôle |
|---|---|
| `cybershield/supply_chain/parsers.py` | Découverte et lecture des fichiers de dépendances |
| `cybershield/supply_chain/osv_client.py` | Requêtes groupées OSV, calcul CVSS v3, version corrective |
| `cybershield/supply_chain/outdated.py` | Dernières versions stables sur les registres officiels |
| `cybershield/supply_chain/secret_scanner.py` | Détection et masquage des secrets |
| `cybershield/supply_chain/sbom.py` | Génération du SBOM CycloneDX |
| `cybershield/supply_chain/audit.py` | Orchestration et score de risque |
| `cybershield/supply_chain/report.py` | Rapports HTML, JSON, CSV |
| `cybershield/cli.py` | Interface en ligne de commande |

Robustesse : relances automatiques, délais maximaux, cache local de 24 h, requêtes parallèles,
erreurs journalisées sans interrompre l'audit.

## Tests

```bash
pip install -e ".[dev]"
pytest -q
```

Les tests simulent les API externes : ils s'exécutent sans réseau.

---

## Feuille de route : plateforme Cyber Shield 253

| Module | Statut |
|---|---|
| **1. Supply Chain Audit** (CLI + interface web) | ✅ Prototype fonctionnel, en ligne |
| **2. Surface d'exposition** : score de sécurité des domaines .dj (SPF, DKIM, DMARC, TLS, en-têtes HTTP, DNSSEC) | 🔜 En développement |
| **3. SOC Lite** : agent de collecte de logs, règles Sigma, alertes et tickets d'incident | 📅 Planifié |
| **4. Conformité ISO 27001** : correspondance des constats avec les contrôles et plan d'action | 📅 Planifié |
| **Tableau de bord web** multi-organisations (FastAPI, PostgreSQL, MFA, rôles) | 📅 Planifié |

## Auteur

**Abdoulkader Abdila Mohamed** (MEKLA_BOY), ingénieur en cybersécurité et analyste SOC, Djibouti 🇩🇯

- GitHub : [@mekladeveloppeur](https://github.com/mekladeveloppeur)
- Portfolio : [cyberpcmekla.netlify.app](https://cyberpcmekla.netlify.app/)

## Licence

MIT. Voir [LICENSE](LICENSE).

> ⚠️ Le dossier `examples/projet-demo-vulnerable` contient volontairement des dépendances
> vulnérables et des secrets **fictifs** à des fins de démonstration.
