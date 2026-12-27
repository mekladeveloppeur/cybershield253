# Plateforme web : mise en ligne et utilisation

## Mise en ligne sur Render

1. Sur [Neon](https://neon.tech), créez un projet **cybershield** et copiez l'adresse de connexion (`postgresql://...`).
2. Sur Render, service **cybershield253 → Environment**, ajoutez :

| Variable | Valeur |
|---|---|
| `DATABASE_URL` | l'adresse Neon |
| `DJANGO_SECRET_KEY` | bouton **Generate** |
| `ADMIN_UTILISATEUR` | votre identifiant |
| `ADMIN_MOT_DE_PASSE` | 12 caractères au minimum, utilisé nulle part ailleurs |
| `ADMIN_CHEMIN` | adresse secrète de l'administration, par exemple le résultat de `echo "espace-$(openssl rand -hex 8)"` |

3. Déployez. Quand `/health` répond `"base": "permanente"`, connectez-vous sur
   `https://votre-site/ADMIN_CHEMIN/`. Gardez cette adresse dans vos favoris : elle n'est écrite nulle part sur le site.
   La première fois, le site affiche un code QR : scannez-le avec Aegis ou Google Authenticator, puis gardez les 10 codes
   de secours. Faites-le tout de suite après la mise en ligne.
4. Supprimez `ADMIN_MOT_DE_PASSE` de Render : le compte existe déjà.

Sans `DATABASE_URL`, le site marche mais **tout ce que vous écrivez est effacé à chaque déploiement**.

Réglages facultatifs : `ALERTES_JOURS` (30), `ALERTES_MAX` (5000),
`DJANGO_HOSTS` (nom de domaine personnel).

## Publier une actualité

Administration → **Actualités → Ajouter**. Écrivez, cochez **publié**, enregistrez. Une date future programme la publication.

**Chercher les nouveautés** lit les alertes du CERT-FR et les failles exploitées de la CISA (30 derniers jours) et
prépare des brouillons. Seuls le titre et le lien sont repris : le résumé et l'analyse sont à écrire.

## Ajouter un projet

Administration → **Projets → Ajouter**. L'état peut être Idée, En construction ou Disponible.

## Recevoir de vraies alertes

- Wazuh : `sudo bash integrations/wazuh/relier_console.sh`
- Splunk : [`integrations/splunk`](../integrations/splunk/README.md)
- Autres outils : [`integrations/autres`](../integrations/autres/README.md)

Ne reliez que des systèmes que vous avez le droit de surveiller. Pour une entreprise, demandez son accord écrit : ses
alertes contiennent des noms de machines et des adresses IP, et seront hébergées chez Render et Neon.

## Recevoir le nombre de visites chaque matin

1. Créez un jeton avec `openssl rand -hex 24`, puis ajoutez-le dans Render sous le nom `VISITES_JETON`.
2. Ouvrez https://script.google.com, créez un projet et collez `integrations/rapport-visites/rapport-visites.gs`.
3. Remplissez les premières lignes avec le même jeton et votre adresse e-mail, puis lancez la fonction `installer`.

Pour être prévenu dès qu'un nouveau visiteur arrive : dans le script, **Déployer → Nouveau déploiement → Application Web**,
exécuter en tant que vous, accès **Tout le monde**. Copiez l'adresse obtenue dans Render sous le nom `VISITES_ALERTE`.
Une alerte part au maximum toutes les 15 minutes. Elle donne la page, le type d'appareil et le site d'origine, jamais l'identité.

Le script Google lit `/api/visites/` et envoie l'e-mail depuis votre compte, car Render gratuit bloque l'envoi d'e-mails.
WhatsApp est facultatif et passe par CallMeBot, un service externe : seuls les totaux lui sont envoyés.

Le site compte des visiteurs, pas des identités. Aucune adresse IP n'est gardée. Les robots connus et l'équipe connectée
ne sont pas comptés. Une même personne sur son téléphone et sur son ordinateur compte pour deux visiteurs, et plusieurs
personnes derrière la même connexion avec le même navigateur peuvent compter pour une seule.

## Sécurité

Jetons gardés sous forme d'empreinte, 120 alertes par minute et par source, blocage après 8 mots de passe refusés,
numéros de carte masqués à la réception, images réencodées, HTML des articles nettoyé, CSP stricte.
La double authentification est obligatoire pour l'administration et la console.

**Téléphone et codes de secours perdus** : dans Render, ajoutez `ADMIN_REINITIALISER_2FA` = `identifiant:2026-12-27` (la
date du jour), redéployez, reconnectez-vous, puis supprimez cette variable. Elle ne marche que le jour indiqué.
