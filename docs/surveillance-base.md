# Surveiller une base de données

`cybershield surveiller-base` lit le journal des requêtes et signale les lectures massives et les exports de
tables sensibles. Pendant la nuit (20 h à 6 h, heure de Djibouti), la gravité passe à **critique**.

## Préparer le journal

**MySQL ou MariaDB** :

```ini
[mysqld]
slow_query_log=1
slow_query_log_file=/var/log/mysql/slow.log
long_query_time=0
```

**PostgreSQL**, avec l'extension `pgaudit` (paquet `postgresql-16-pgaudit` sous Ubuntu) :

```ini
shared_preload_libraries = 'pgaudit'
pgaudit.log = 'read'
pgaudit.log_rows = on
log_line_prefix = '%m [%p] user=%u,db=%d,app=%a,client=%h '
```

> **Attention.** Ces journaux enregistrent toutes les lectures. Ils grossissent vite, ralentissent un peu la base et
> **peuvent contenir des numéros de carte** présents dans les requêtes. Limiter leur accès, activer la rotation,
> essayer d'abord hors production, et les contrôler avec `cybershield cartes`.

## Utiliser

```bash
# Essai sur des journaux d'exemple
cybershield surveiller-base examples/journaux-base-demo/mariadb-slow.log
cybershield surveiller-base examples/journaux-base-demo/postgresql-pgaudit.log

# En continu, toutes les 5 minutes : --etat évite de relire et de répéter les alertes
cybershield surveiller-base /var/log/mysql/slow.log --etat /var/lib/cybershield/etat.json \
    --tables carte,paiement,client --seuil 500 \
    --autoriser "sauvegarde@10.0.0.5=01:00-03:00" \
    --evenements /var/log/cybershield/evenements.json
```

`--autoriser` exige le bon compte, la bonne machine **et** le bon horaire. Un vol du compte de sauvegarde utilisé
ailleurs ou à une autre heure reste donc signalé.

## Limites

- PostgreSQL ne donne pas le nombre de lignes d'un `COPY` : l'export est signalé, sans volume.
- Une vue ou une procédure stockée qui lit une table sensible sous un autre nom n'est pas reconnue : ajouter son nom à `--tables`.
- Une copie des fichiers de la base ou une image du disque ne passe pas par ce journal.
- Un administrateur de la base peut désactiver le journal : l'envoyer vite vers Wazuh.
- Une lecture fractionnée à cheval sur deux passages est comptée à partir du dernier passage seulement.
