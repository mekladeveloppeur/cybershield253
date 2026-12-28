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

### Module 2 : données de carte bancaire

Cherche les **numéros de carte** et les **CVV** oubliés dans des journaux (`.gz` compris), CSV, JSON, exports SQL,
PDF, fichiers Excel et bases actives. Surveille aussi les lectures massives et les exports.

```bash
# Essai sur des données fictives (numéros de test)
cybershield cartes examples/donnees-carte-demo

# Écrire aussi des copies sans données de carte (les originaux ne changent pas)
cybershield cartes /var/log/mon-appli --copie-masquee ./logs-propres

# Envoyer des événements à Wazuh, ou bloquer un pipeline
cybershield cartes /var/log/mon-appli --evenements /var/log/cybershield/cartes.json
cybershield cartes logs/ --fail-on elevee

# PDF, Excel et bases : bibliothèques facultatives
pip install -e ".[documents,bases]"
cybershield cartes ./documents
cybershield cartes-base postgresql://audit@serveur/boutique      # lecture seule, mot de passe demandé

# Lectures massives et exports, de jour comme de nuit
cybershield surveiller-base examples/journaux-base-demo/mariadb-slow.log
```

Pour `cartes-base`, créer un compte dédié qui n'a que le droit `SELECT`.

| Constat | Gravité | Exigence |
|---|---|---|
| CVV ou piste magnétique conservé | Critique | PCI DSS 3.3.1 |
| Numéro de carte en clair, avec un indice autour | Élevée | PCI DSS 3.5.1 |
| Numéro de carte possible, sans indice | Moyenne | PCI DSS 3.5.1 |

Un numéro est retenu s'il a la forme d'un réseau connu (Visa, Mastercard, American Express, Discover, JCB,
UnionPay, Diners) **et** passe l'algorithme de Luhn. Les rapports ne contiennent jamais de numéro complet.

**Limites :** pas de lecture des images, PDF scannés, anciens `.xls` ni données chiffrées ; dans une base, seules les
10 000 premières lignes de chaque table sont lues (`--lignes`) ; les cartes locales hors de ces
réseaux ne sont pas reconnues ; un numéro coupé sur deux lignes n'est pas vu. Une analyse vide ne prouve pas
la conformité et ne remplace pas un audit PCI DSS mené par un QSA.

Une version web est disponible sur la page `/cartes` : le texte est analysé **dans le navigateur**, rien n'est envoyé au serveur.

Voir aussi la [surveillance d'une base](docs/surveillance-base.md), l'[intégration Wazuh](integrations/wazuh/README.md) et le [playbook](playbooks/PB-donnees-de-carte.md).

### Module Imprimantes (prototype)

Trouve les imprimantes d'un réseau **privé**, lit leur configuration et donne une note de A à F.
À lancer depuis un ordinateur du même réseau, **avec l'accord du responsable**.

```bash
cybershield imprimantes --demo                                          # fausse imprimante, sans risque
cybershield imprimantes 192.168.1.50 --accord "Nom, fonction"           # une imprimante
cybershield imprimantes 192.168.1.0/24 --accord "Nom, fonction"         # un réseau, 256 adresses au maximum
```

Sur le site, la page `/imprimantes` donne le même outil en un seul fichier, `cybershield-imprimantes.pyz`, sans rien à installer
d'autre que Python 3.8 ou plus récent.

Contrôles : Telnet, FTP, SNMP « public », page d'administration sans HTTPS, port 9100, IPP sans chiffrement, LPD, ancien TLS.
L'outil **lit seulement** : il n'essaie aucun mot de passe, n'imprime rien et ne change aucun réglage.

**Limites :** prototype essayé sur une imprimante fictive et, en laboratoire, avec de vrais logiciels (ippeveprinter de CUPS et Net-SNMP), pas encore sur une
imprimante de bureau. Il ne sait pas si le mot de passe d'usine a été changé, donc la note
ne dépasse pas B sans `--mot-de-passe-change`. Les bulletins CVE sont « à vérifier » selon le modèle exact. Il ne détecte pas
une imprimante déjà piratée et ne remplace pas un test d'intrusion.

### Module Domaine et console

```bash
cybershield console                                   # menu : domaine, fiche, IP, lien, mot de passe, fichier, imprimantes, Bouclier Rançon
python3 cybershield-console.pyz domaine site.dj       # le même outil en un seul fichier, téléchargé sur /console
```

Le contrôle d'un domaine lit SPF, DMARC, DKIM, HTTPS, le certificat, l'ancien TLS et les noms publiés dans les certificats.
Sources publiques, sans clé : DNS de Cloudflare et Google, crt.sh, rdap.org et Pwned Passwords. Le site refuse les adresses privées,
limite chaque visiteur à 20 contrôles par heure et n'écrit pas le nom demandé.

### Module Bouclier Rançon

```bash
python3 cybershield-console.pyz rancon demo                      # démo guidée, avec de faux fichiers
python3 cybershield-console.pyz rancon pieges ~/Documents        # pose des fichiers pièges
python3 cybershield-console.pyz rancon surveiller ~/Documents    # alerte si un piège change ou si des fichiers deviennent illisibles
python3 cybershield-console.pyz rancon sauver ~/Documents /media/usb
```

Chaque sauvegarde est datée, puis restaurée pour de vrai dans un dossier provisoire et relue fichier par fichier.
La simulation n'accepte aucun chemin : elle ne touche que les faux fichiers qu'elle vient de créer.

**Limites :** il alerte, il n'arrête pas l'attaque et ne remplace pas un antivirus. La surveillance s'arrête avec le terminal.
Démo essayée sous Linux ; les essais sous Windows se font dans GitHub Actions.

### Limites du domaine et de la console

Aucune recherche de personnes. Un sélecteur DKIM inhabituel n'est pas trouvé, donc DKIM ne retire jamais de points.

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
cybershield-web migrate              # prepare la base
cybershield-web createsuperuser      # votre compte d'administration, une seule fois
cybershield-web                      # puis ouvrir http://127.0.0.1:8080
```

Mesures de sécurité de l'interface : code jamais exécuté et supprimé après l'audit, protection
contre les archives piégées (zip-slip, zip-bomb, liens symboliques), dépôts publics uniquement par
HTTPS avec clone superficiel et délai maximal, taille limitée (25 Mo envoyés, 150 Mo décompressés),
limitation à 15 audits par heure et par adresse IP, en-têtes de sécurité HTTP (CSP, HSTS,
X-Frame-Options), rapports effacés après 24 h, conteneur exécuté sans privilèges root.

### Actualités, projets et console SOC

Le site est une application Django : actualités et projets gérés dans l'administration, alertes de Wazuh et de Splunk dans
`/soc/alertes/`. Guide complet : [`docs/plateforme.md`](docs/plateforme.md).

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
| **2. Données de carte** : fichiers, PDF, Excel, bases actives, lectures massives et exports | ✅ Première version |
| **3. Surface d'exposition** : score de sécurité des domaines .dj (SPF, DKIM, DMARC, TLS, en-têtes HTTP, DNSSEC) | 🔜 En développement |
| **4. SOC Lite** : console d'alertes Wazuh, Splunk et autres SIEM, notes d'analyse | ✅ Première version |
| **5. Conformité ISO 27001** : correspondance des constats avec les contrôles et plan d'action | 📅 Planifié |
| **Imprimantes** : configuration des imprimantes réseau | 🧪 Prototype |
| **Domaine et console** : ce qu'Internet voit d'une entreprise, et huit contrôles dans le terminal | 🧪 Prototype |
| **Bouclier Rançon** : fichiers pièges, alerte et sauvegarde testée contre les rançongiciels | 🧪 Démo |
| **Actualités et projets** administrés avec Django | ✅ Première version |
| **Plusieurs organisations** et rôles | 📅 Planifié |

## Auteur

**Abdoulkader Abdila Mohamed** (MEKLA_BOY), ingénieur en cybersécurité et analyste SOC, Djibouti 🇩🇯

- GitHub : [@mekladeveloppeur](https://github.com/mekladeveloppeur)
- Portfolio : [cyberpcmekla.netlify.app](https://cyberpcmekla.netlify.app/)

## Licence

MIT. Voir [LICENSE](LICENSE).

> ⚠️ Le dossier `examples/projet-demo-vulnerable` contient volontairement des dépendances
> vulnérables et des secrets **fictifs** à des fins de démonstration.
