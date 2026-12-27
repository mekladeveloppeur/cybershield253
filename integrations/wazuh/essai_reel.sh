#!/usr/bin/env bash
# Essai reel : un evenement traverse votre Wazuh puis arrive dans la console en ligne.
#   sudo bash integrations/wazuh/essai_reel.sh
# Utilise uniquement les journaux d'exemple du projet (numeros de carte de test).
set -uo pipefail
OSSEC="${OSSEC:-/var/ossec}"; ICI="$(cd "$(dirname "$0")" && pwd)"; RACINE="$(cd "$ICI/../.." && pwd)"
EVENEMENTS="${EVENEMENTS:-/var/log/cybershield/evenements.json}"; SUIVI="$OSSEC/logs/integrations.log"; ALERTES="$OSSEC/logs/alerts/alerts.json"
ATTENTE="${ATTENTE:-240}"; CS="$RACINE/.venv/bin/cybershield"; [ -x "$CS" ] || CS="$(command -v cybershield || true)"
non() { echo "ÉCHEC  $1"; echo "       $2"; exit 1; }
oui() { echo "OK     $1"; }
lignes() { [ -f "$1" ] && wc -l < "$1" || echo 0; }

[ -r "$OSSEC/etc/ossec.conf" ] || non "Lecture de Wazuh" "Lancez avec sudo, sur le serveur Wazuh."
[ -n "$CS" ] || non "Commande cybershield" "Installez le projet dans $RACINE/.venv."
[ -s "$OSSEC/etc/cybershield.json" ] || non "Lien avec la console" "Lancez d'abord : sudo bash integrations/wazuh/relier_console.sh"
grep -q "custom-cybershield.py" "$OSSEC/etc/ossec.conf" || non "Bloc integration" "Relancez relier_console.sh."
grep -q "$EVENEMENTS" "$OSSEC/etc/ossec.conf" || non "Lecture des événements" "Ajoutez le bloc <localfile> de integrations/wazuh/README.md."
if [ -z "${SANS_SERVICE:-}" ]; then
  "$OSSEC/bin/wazuh-control" status 2>/dev/null | grep -q "wazuh-integratord is running" || non "Service d'envoi" "sudo systemctl restart wazuh-manager"
fi
oui "Wazuh est relié à la console"

AV_A=$(lignes "$ALERTES"); AV_S=$(lignes "$SUIVI"); SORTIE="$(mktemp -d)"; trap 'rm -rf "$SORTIE"' EXIT
mkdir -p "$(dirname "$EVENEMENTS")"
"$CS" cartes "$RACINE/examples/donnees-carte-demo/paiements.log" -q -o "$SORTIE" --evenements "$EVENEMENTS" >/dev/null 2>&1
[ -s "$EVENEMENTS" ] || non "Événements d'exemple" "Le fichier $EVENEMENTS n'a pas été écrit."
oui "Événements d'exemple écrits"

echo "       Attente de Wazuh et du site (jusqu'à $ATTENTE secondes)..."
RECUES=0; ENVOYEES=0; FIN=$((SECONDS + ATTENTE)); STABLE=0
while [ $SECONDS -lt $FIN ]; do
  sleep "${PAS:-5}"
  RECUES=$(tail -n +$((AV_A + 1)) "$ALERTES" 2>/dev/null | grep -c '"id":"10010[1-3]"')
  NOUV=$(tail -n +$((AV_S + 1)) "$SUIVI" 2>/dev/null | grep "cybershield:" | grep -v "non envoyee" | grep -c "envoyee")
  if [ "$NOUV" -gt 0 ] && [ "$NOUV" -eq "$ENVOYEES" ]; then STABLE=$((STABLE + 1)); else STABLE=0; fi
  ENVOYEES=$NOUV
  [ "$STABLE" -ge 2 ] && break
done
[ "$RECUES" -gt 0 ] || non "Détection par Wazuh" "Aucune alerte 100101 à 100103. Lancez : sudo bash integrations/wazuh/tester_regles.sh"
oui "Wazuh a créé $RECUES alertes"
if [ "$ENVOYEES" -eq 0 ]; then
  tail -n +$((AV_S + 1)) "$SUIVI" 2>/dev/null | grep "cybershield:" | tail -3
  non "Envoi vers la console" "« reponse 401 » : jeton faux. « ConnectionError » ou « ReadTimeout » : site endormi ou réseau coupé, relancez."
fi
oui "La console a accepté $ENVOYEES alertes"
echo; echo "Essai réel réussi. Elles sont visibles sur le site, dans SOC."
