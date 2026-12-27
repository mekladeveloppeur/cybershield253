# Playbook : données de carte trouvées en clair

**Règles liées :** 100101 à 100103, 100111 à 100114. **Exigences :** PCI DSS 3.3.1, 3.5.1.

## 1. Qualifier
- Ouvrir le rapport et vérifier le fichier, la ligne et le nombre de cartes.
- S'agit-il de numéros de test ? Le rapport signale les plus connus.
- **Ne jamais copier un numéro complet** dans un ticket, un e-mail ou une capture d'écran.
- CVV ou piste magnétique : traiter comme critique.

### Cas d'une lecture massive ou d'un export (100111 à 100114)
- Appeler le propriétaire du compte : l'opération était-elle prévue ? Ne pas se fier à une réponse par e-mail.
- Si elle ne l'était pas : bloquer le compte, couper ses sessions, conserver les journaux, passer à l'étape 3.
- Si c'est une sauvegarde normale : l'ajouter à `--autoriser` avec son compte, sa machine et son horaire.

## 2. Contenir
- Limiter l'accès au fichier aux seules personnes qui traitent l'incident.
- Arrêter l'écriture à la source (niveau de journalisation, correctif provisoire).
- Suspendre l'envoi de ce journal vers d'autres systèmes.

## 3. Enquêter
- Qui a lu le fichier, et depuis quand contient-il ces données ?
- Où sont les copies : SIEM, sauvegardes, e-mails, postes de développeurs ?
- Y a-t-il un signe d'accès non autorisé ou d'export ? Si oui, ouvrir un **incident de fuite de données**.

## 4. Prévenir les bonnes personnes
- Responsable sécurité et direction.
- Banque acquéreuse ou prestataire de paiement : suivre le contrat et leurs consignes.
- Service juridique, pour les obligations de notification.
- En cas de fuite possible, **demander quelles preuves conserver avant de supprimer quoi que ce soit**.

## 5. Corriger
- Supprimer les CVV et les pistes, masquer les numéros, y compris dans les copies.
- Corriger l'application : ne jamais journaliser la requête de paiement entière.
- Relancer `cybershield cartes` et vérifier que le résultat est vide.

## 6. Clôturer
- Rédiger le rapport : cause, durée, volume, actions, responsable.
- Ajouter le contrôle dans la CI : `cybershield cartes logs/ --fail-on elevee`.
