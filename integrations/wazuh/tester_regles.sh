#!/usr/bin/env bash
# Cyber Shield 253 : verifie les regles sur un vrai serveur Wazuh avec wazuh-logtest.
# Usage : sudo bash tester_regles.sh
# Installe les regles pour l'essai. En cas d'echec, remet l'etat d'avant.
# Le service Wazuh n'est pas redemarre.
set -u
cd "$(dirname "$0")" || exit 2
OSSEC="${WAZUH_HOME:-/var/ossec}"
LOGTEST="$OSSEC/bin/wazuh-logtest"
DEST="$OSSEC/etc/rules/cybershield_rules.xml"

if [ ! -x "$LOGTEST" ]; then
  echo "wazuh-logtest introuvable dans $OSSEC/bin."
  echo "Ce test se lance sur le SERVEUR Wazuh (manager), avec sudo, pas sur un agent."
  exit 2
fi

SAVE=""
if [ -f "$DEST" ]; then SAVE="$(mktemp)"; cp -p "$DEST" "$SAVE"; fi
restore() {
  if [ -n "$SAVE" ]; then cp -p "$SAVE" "$DEST"; else rm -f "$DEST"; fi
}
cp cybershield_rules.xml "$DEST" || exit 2
chown wazuh:wazuh "$DEST" 2>/dev/null
chmod 660 "$DEST"

ok=0; ko=0
while IFS=$'\t' read -r rule level event; do
  [ -z "$rule" ] && continue
  out="$(printf '%s\n' "$event" | timeout 60 "$LOGTEST" 2>&1)"
  got_rule="$(printf '%s\n' "$out" | sed -n "s/^[[:space:]]*id: '\([0-9]*\)'.*/\1/p" | tail -1)"
  got_level="$(printf '%s\n' "$out" | sed -n "s/^[[:space:]]*level: '\([0-9]*\)'.*/\1/p" | tail -1)"
  if [ "$got_rule" = "$rule" ] && [ "$got_level" = "$level" ]; then
    echo "OK     règle $rule, niveau $level"; ok=$((ok + 1))
  else
    echo "ECHEC  attendu $rule/$level, obtenu ${got_rule:-aucune}/${got_level:-aucun}"; ko=$((ko + 1))
    printf '%s\n' "$out" | tail -15 | sed 's/^/         /'
  fi
done < essais.tsv

echo; echo "$ok réussi(s), $ko échec(s)"
if [ "$ko" -gt 0 ]; then
  restore; [ -n "$SAVE" ] && rm -f "$SAVE"
  echo "Règles retirées : l'état d'avant est rétabli."
  exit 1
fi
[ -n "$SAVE" ] && rm -f "$SAVE"
echo "Règles validées et installées. Pour les activer : sudo systemctl restart wazuh-manager"
