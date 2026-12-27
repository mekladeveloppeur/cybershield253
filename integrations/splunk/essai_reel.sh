#!/usr/bin/env bash
# Essai reel avec un vrai Splunk Enterprise (version d'essai) dans Docker, sur votre PC.
#   sudo bash integrations/splunk/essai_reel.sh            lance l'essai
#   sudo bash integrations/splunk/essai_reel.sh --arreter  supprime Splunk et ses donnees
# Il faut un processeur x86-64, 4 Go de memoire libre et environ 10 Go de disque.
set -uo pipefail
NOM=cs253-splunk; IMAGE="${SPLUNK_IMAGE:-splunk/splunk:latest}"; ICI="$(cd "$(dirname "$0")" && pwd)"
APP=/opt/splunk/etc/apps/cybershield253
non() { echo "ÉCHEC  $1"; echo "       $2"; exit 1; }
oui() { echo "OK     $1"; }

docker info >/dev/null 2>&1 || non "Docker" "Docker n'est pas installé, ou il faut lancer ce script avec sudo."
if [ "${1:-}" = "--arreter" ]; then docker rm -fv "$NOM" >/dev/null && oui "Splunk est supprimé"; exit; fi
docker container inspect "$NOM" >/dev/null 2>&1 && non "Conteneur $NOM" "Il existe déjà. Supprimez-le avec : sudo bash $0 --arreter"

echo "Splunk demande d'accepter ses conditions : https://www.splunk.com/en_us/legal/splunk-general-terms.html"
read -rp "Les avez-vous lues et les acceptez-vous ? (oui/non) " REPONSE
[ "$REPONSE" = "oui" ] || { echo "Arrêté : rien n'a été installé."; exit 1; }
read -rsp "Collez l'adresse complète de la source Splunk, puis Entrée : " ADRESSE; echo
[[ "$ADRESSE" =~ ^https://([A-Za-z0-9.-]+)/api/alertes/[A-Za-z0-9_-]{40,64}/$ ]] || non "Adresse" "Elle ressemble à https://.../api/alertes/JETON/"
HOTE="${BASH_REMATCH[1]//./\\\\.}"

TMP="$(mktemp -d)"; chmod 700 "$TMP"; trap 'rm -rf "$TMP"' EXIT
MDP="Cs253-$(od -An -tx1 -N12 /dev/urandom | tr -d ' \n')"
printf 'SPLUNK_START_ARGS=--accept-license\nSPLUNK_GENERAL_TERMS=--accept-sgt-current-at-splunk-com\nSPLUNK_PASSWORD=%s\n' "$MDP" > "$TMP/env"
echo "       Téléchargement et démarrage de Splunk (5 à 15 minutes)..."
docker run -d --name "$NOM" --hostname "$NOM" --env-file "$TMP/env" -p 127.0.0.1:8000:8000 "$IMAGE" >/dev/null || non "Démarrage" "Voir le message de Docker."
pret() {
  local fin=$((SECONDS + ${ATTENTE:-900}))
  while [ $SECONDS -lt $fin ]; do
    [ "$(docker inspect -f '{{.State.Health.Status}}' "$NOM" 2>/dev/null)" = healthy ] && return 0
    [ "$(docker inspect -f '{{.State.Running}}' "$NOM" 2>/dev/null)" = true ] || break
    sleep "${PAS:-10}"
  done
  docker logs --tail 15 "$NOM" 2>&1; return 1
}
pret || non "Démarrage" "Splunk ne répond pas. La mémoire est peut-être insuffisante."
oui "Un vrai Splunk est démarré"

mkdir -p "$TMP/app/local"; cp "$ICI/app/"*.conf "$TMP/app/local/"
sed -i "s#@ADRESSE@#$ADRESSE#; s#@HOTE@#$HOTE#" "$TMP/app/local/"*.conf
for i in $(seq 1 15); do
  echo "$(date -u '+%Y-%m-%d %H:%M:%S') $NOM sshd[4242]: Failed password for invalid user admin from 203.0.113.50 port $((40000 + i)) ssh2"
done > "$TMP/essai.log"
docker cp "$TMP/app" "$NOM:$APP" >/dev/null && docker exec -u root "$NOM" chown -R splunk:splunk "$APP" || non "Installation de l'alerte" "Voir le message de Docker."
docker restart "$NOM" >/dev/null; sleep "${PAS:-10}"; pret || non "Redémarrage" "Splunk ne répond pas."
oui "La règle « force brute SSH » est installée"
docker cp "$TMP/essai.log" "$NOM:/tmp/essai.log" >/dev/null && docker exec -u root "$NOM" chown splunk:splunk /tmp/essai.log
docker exec -u splunk -e MDP="$MDP" "$NOM" sh -c '/opt/splunk/bin/splunk add oneshot /tmp/essai.log -sourcetype linux_secure -index main -auth "admin:$MDP"' >/dev/null 2>&1 \
  || non "Journal d'exemple" "Splunk a refusé le fichier."
oui "15 échecs SSH fictifs envoyés à Splunk"

echo "       Attente de l'alerte (la recherche tourne chaque minute)..."
FIN=$((SECONDS + ${ATTENTE_ALERTE:-300})); LIGNE=""
while [ $SECONDS -lt $FIN ]; do
  LIGNE="$(docker exec -u splunk "$NOM" sh -c 'grep -h "action=webhook" /opt/splunk/var/log/splunk/splunkd.log | grep -oE "HTTP status=[0-9]+|HTTP Error [0-9]+|not allowed|allow ?list" | tail -1' 2>/dev/null)"
  [ -n "$LIGNE" ] && break
  sleep "${PAS:-10}"
done
case "$LIGNE" in
  *"status=20"*) oui "La console a répondu : $LIGNE"; echo; echo "Essai réel réussi. L'alerte « Force brute SSH » est visible sur le site, dans SOC." ;;
  "") non "Envoi de l'alerte" "Aucun envoi en 5 minutes. Regardez d'abord la page SOC du site." ;;
  *) non "Envoi de l'alerte" "Réponse : $LIGNE (401 : adresse fausse ; 5xx : site endormi, attendez la minute suivante)." ;;
esac
echo "Quand vous avez fini : sudo bash $0 --arreter"
