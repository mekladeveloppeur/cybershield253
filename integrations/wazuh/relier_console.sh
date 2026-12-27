#!/usr/bin/env bash
# Relie Wazuh a la console Cyber Shield 253.
#   sudo bash integrations/wazuh/relier_console.sh            installe ou met a jour
#   sudo bash integrations/wazuh/relier_console.sh --retirer  enleve le lien
# Le jeton est demande sans etre affiche. ossec.conf est sauvegarde avant modification.
set -euo pipefail
OSSEC="${OSSEC:-/var/ossec}"; CONF="$OSSEC/etc/ossec.conf"; REGLAGES="$OSSEC/etc/cybershield.json"
SCRIPT="$OSSEC/integrations/custom-cybershield.py"; ICI="$(cd "$(dirname "$0")" && pwd)"
DEBUT="<!-- cybershield-console debut -->"; FIN="<!-- cybershield-console fin -->"

[ -w "$CONF" ] || { echo "Lancez ce script avec sudo, sur le serveur Wazuh."; exit 1; }
SAUVE="$CONF.avant-console-$(date +%Y%m%d-%H%M%S)"; cp -p "$CONF" "$SAUVE"
retablir() { cp -p "$SAUVE" "$CONF"; echo "Échec : ossec.conf a été rétabli."; exit 1; }
sed -i "/$DEBUT/,/$FIN/d" "$CONF"

if [ "${1:-}" = "--retirer" ]; then
  rm -f "$SCRIPT" "$REGLAGES"
else
  SITE="${CYBERSHIELD_SITE:-https://cybershield253.onrender.com}"; NIVEAU="${NIVEAU:-7}"
  [[ "$NIVEAU" =~ ^([1-9]|1[0-5])$ ]] || { echo "NIVEAU doit être entre 1 et 15."; retablir; }
  read -rsp "Collez le jeton de la source Wazuh, puis Entrée : " JETON; echo
  [[ "$JETON" =~ ^[A-Za-z0-9_-]{40,64}$ ]] || { echo "Ce n'est pas un jeton de la console."; retablir; }
  ( umask 027; printf '{"adresse": "%s/api/alertes/", "jeton": "%s"}\n' "${SITE%/}" "$JETON" > "$REGLAGES" )
  install -m 750 "$ICI/custom-cybershield.py" "$SCRIPT"
  if [ -z "${SANS_REDEMARRAGE:-}" ]; then chown root:wazuh "$SCRIPT" "$REGLAGES"; fi
  chmod 640 "$REGLAGES"
  cat >> "$CONF" <<XML
$DEBUT
<ossec_config>
  <integration>
    <name>custom-cybershield.py</name>
    <level>$NIVEAU</level>
    <alert_format>json</alert_format>
  </integration>
</ossec_config>
$FIN
XML
fi
[ -n "${SANS_REDEMARRAGE:-}" ] && { echo "Fichiers prêts."; exit 0; }
systemctl restart wazuh-manager || { cp -p "$SAUVE" "$CONF"; systemctl restart wazuh-manager || true; retablir; }
echo "C'est fait. Suivi : sudo tail -f $OSSEC/logs/integrations.log"
