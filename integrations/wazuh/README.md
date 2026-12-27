# Relier Cyber Shield 253 à Wazuh

> État : règles validées le 27 décembre 2026 sur Wazuh 4.7.5 (serveur, Ubuntu 24.04) : 9 essais sur 9,
> puis 7 alertes sur 7 reçues de bout en bout avec les données d’exemple.

## 1. Tester les règles (sur le serveur Wazuh)

```bash
sudo bash integrations/wazuh/tester_regles.sh
sudo systemctl restart wazuh-manager      # seulement si tout est réussi
```

## 2. Envoyer les événements (sur la machine surveillée)

Tâches planifiées (`sudo crontab -e`) :

```cron
17 2 * * * /usr/local/bin/cybershield cartes /var/log/mon-appli -q -o /var/lib/cybershield --evenements /var/log/cybershield/evenements.json
*/5 * * * * /usr/local/bin/cybershield surveiller-base /var/log/mysql/slow.log -q --etat /var/lib/cybershield/etat.json --evenements /var/log/cybershield/evenements.json
```

Dans `/var/ossec/etc/ossec.conf` de l'agent, puis `sudo systemctl restart wazuh-agent` :

```xml
<localfile>
  <log_format>json</log_format>
  <location>/var/log/cybershield/evenements.json</location>
</localfile>
```

## Règles

| Règle | Déclencheur | Niveau |
|---|---|---|
| 100101 | CVV ou piste magnétique conservé | 13 |
| 100102 | Numéro de carte en clair | 10 |
| 100103 | Numéro de carte possible, à vérifier | 7 |
| 100111 | Lecture massive d'une table sensible | 10 |
| 100112 | Export d'une table sensible | 10 |
| 100113 | Lecture massive pendant la nuit | 13 |
| 100114 | Export pendant la nuit | 13 |

Prévoir une rotation de `evenements.json` avec `logrotate`.

## Envoyer les alertes à la console en ligne

```bash
sudo bash integrations/wazuh/relier_console.sh             # niveau 7 et plus
sudo NIVEAU=10 bash integrations/wazuh/relier_console.sh   # seulement les plus graves
sudo bash integrations/wazuh/relier_console.sh --retirer   # enlever le lien
```

Le script demande le jeton de la source créée dans l'administration. Le journal brut (`full_log`) n'est jamais envoyé.

### Essai réel

```bash
sudo bash integrations/wazuh/essai_reel.sh
```

Des événements d'exemple passent par votre Wazuh, puis arrivent dans la console. Chaque étape affiche `OK` ou `ÉCHEC`.
