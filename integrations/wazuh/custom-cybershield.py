#!/var/ossec/framework/python/bin/python3
"""
Envoie les alertes de Wazuh a la console Cyber Shield 253.
Installe par relier_console.sh. Wazuh lance ce fichier avec le chemin de l'alerte en premier argument.

L'adresse et le jeton sont lus dans /var/ossec/etc/cybershield.json : ils n'apparaissent
ni dans ossec.conf, ni dans la liste des processus.
Le journal brut (full_log) n'est PAS envoye : il peut contenir des donnees personnelles.
"""

import json
import os
import sys
import time

import requests

CONFIG = os.environ.get("CYBERSHIELD_CONFIG", "/var/ossec/etc/cybershield.json")
JOURNAL = os.environ.get("CYBERSHIELD_JOURNAL", "/var/ossec/logs/integrations.log")
ATTENTES = (0, 15, 45)      # l'offre gratuite de Render peut mettre une minute a se reveiller
CHAMPS_DATA = ("srcip", "dstip", "srcuser", "dstuser", "srcport", "dstport", "protocol", "action", "status",
               "event", "source", "module", "kind", "severity", "count", "rows", "table", "user", "client")


def note(message):
    ligne = time.strftime("%Y-%m-%d %H:%M:%S") + " cybershield: " + message
    print(ligne, file=sys.stderr)
    try:
        with open(JOURNAL, "a", encoding="utf-8") as f:
            f.write(ligne + "\n")
    except OSError:
        pass


def reduire(alerte):
    """Ne garde que ce qui sert a l'analyse."""
    regle, agent, donnees = alerte.get("rule") or {}, alerte.get("agent") or {}, alerte.get("data") or {}
    return {
        "id": alerte.get("id"), "timestamp": alerte.get("timestamp"), "location": alerte.get("location"),
        "rule": {c: regle[c] for c in ("id", "level", "description", "groups", "mitre", "firedtimes") if c in regle},
        "agent": {c: agent[c] for c in ("id", "name", "ip") if c in agent},
        "data": {c: donnees[c] for c in CHAMPS_DATA if c in donnees},
    }


def main():
    if len(sys.argv) < 2:
        note("usage : custom-cybershield.py ALERTE")
        return 2
    try:
        with open(CONFIG, encoding="utf-8") as f:
            config = json.load(f)
        with open(sys.argv[1], encoding="utf-8", errors="replace") as f:
            alerte = reduire(json.load(f))
        adresse, jeton = config["adresse"], config["jeton"]
    except (OSError, ValueError, KeyError, AttributeError) as erreur:
        note(f"lecture impossible : {type(erreur).__name__}")
        return 2
    if not adresse.startswith(("https://", "http://127.0.0.1", "http://localhost")):
        note("adresse refusee : https obligatoire")
        return 2
    dernier = ""
    for attente in ATTENTES:
        time.sleep(attente)
        try:
            reponse = requests.post(adresse, json=alerte, headers={"Authorization": "Bearer " + jeton}, timeout=30,
                                    allow_redirects=False)
        except requests.RequestException as erreur:
            dernier = type(erreur).__name__
            continue
        if reponse.status_code in (200, 201):
            note(f"alerte {alerte['id']} envoyee")
            return 0
        dernier = f"reponse {reponse.status_code}"
        if reponse.status_code in (400, 401, 413):     # recommencer ne changerait rien
            break
    note(f"alerte {alerte['id']} non envoyee : {dernier}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
