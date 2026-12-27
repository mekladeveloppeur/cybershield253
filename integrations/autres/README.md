# Relier un autre SIEM ou un script

Créez une source de type **Autre SIEM ou script**, puis envoyez du JSON. Seul `titre` est obligatoire.

```bash
read -rsp "Jeton : " JETON; echo
curl -sS https://cybershield253.onrender.com/api/alertes/ \
  -H "Authorization: Bearer $JETON" -H "Content-Type: application/json" \
  -d '{"titre":"Scan de ports détecté","gravite":"elevee","machine":"srv-web","mitre":"T1046","reference":"exemple-001"}'
```

| Champ | Contenu |
|---|---|
| `titre` | texte de l'alerte |
| `gravite` | `faible`, `moyenne`, `elevee` ou `critique` (les mots anglais marchent aussi) |
| `machine`, `regle`, `mitre` | facultatifs |
| `reference` | identifiant unique : la même référence n'est enregistrée qu'une fois |

Réponses : `201` reçue, `200` déjà reçue, `400` format, `401` jeton, `413` plus de 256 Ko, `429` plus de 120 par minute.
