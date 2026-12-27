# Relier Splunk à la console

> État : format vérifié avec la documentation de Splunk. L'essai sur un vrai Splunk se lance avec `essai_reel.sh`.

## Essai réel sur votre PC, avec Docker

```bash
sudo bash integrations/splunk/essai_reel.sh             # installe un vrai Splunk d'essai et déclenche une alerte
sudo bash integrations/splunk/essai_reel.sh --arreter   # supprime tout
```

Il faut un processeur x86-64, 4 Go de mémoire libre et environ 10 Go de disque.

L'offre **Splunk Free** ne propose pas les alertes : il faut Splunk Enterprise (l'essai suffit) ou Splunk Cloud.

## 1. Créer la source
Dans l'administration du site : **Sources d'alertes → Ajouter**, outil **Splunk**. Copiez l'adresse affichée : elle
contient le jeton, gardez-la secrète.

## 2. Autoriser l'adresse

**Splunk Enterprise 9.0 et plus** : dans `$SPLUNK_HOME/etc/system/local/alert_actions.conf`, puis redémarrez Splunk :

```ini
[webhook]
enable_allowlist = true
allowlist.cybershield = ^https://cybershield253\.onrender\.com/api/alertes/
```

**Splunk Cloud** : Paramètres → Paramètres du serveur → liste d'autorisation des webhooks.

## 3. Créer l'alerte
Exemple : plus de 10 échecs SSH depuis une même adresse en 5 minutes.

```
index=* sourcetype=linux_secure "Failed password"
| rex "from (?<src>\S+) port"
| stats count latest(host) as host by src
| where count > 10
| eval severity="high", mitre="T1110"
```

**Enregistrer sous → Alerte**, toutes les 5 minutes, puis **Ajouter une action → Webhook** et collez l'adresse.

La console lit `severity` (ou `urgency`), `host` (ou `dest`) et `mitre`. Splunk n'envoie que la **première ligne** du résultat.
