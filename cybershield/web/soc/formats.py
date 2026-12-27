"""Traduit les alertes de Wazuh, de Splunk et d'autres outils vers un format commun."""

import hashlib
import json

from cybershield.card_data.detector import detect, redact

MOTS = {"critical": 4, "critique": 4, "fatal": 4, "severe": 4, "emergency": 4, "high": 3, "elevee": 3, "élevée": 3,
        "error": 3, "medium": 2, "moyenne": 2, "warn": 2, "warning": 2, "moderate": 2, "low": 1, "faible": 1,
        "info": 1, "informational": 1, "debug": 1}


class FormatInconnu(ValueError):
    pass


def texte(valeur, taille=250) -> str:
    """Texte court, sans numero de carte ni caractere de controle."""
    if valeur is None:
        return ""
    if isinstance(valeur, (list, tuple)):
        valeur = ", ".join(str(v) for v in valeur[:10])
    propre = "".join(c if c.isprintable() else " " for c in str(valeur)[:taille * 4])
    return redact(propre, detect(propre, allow_ignore=False)).strip()[:taille]


def nettoie(valeur, niveau=0):
    """Copie bornee des details recus."""
    if isinstance(valeur, dict) and niveau < 5:
        return {texte(k, 80): nettoie(v, niveau + 1) for k, v in list(valeur.items())[:40]}
    if isinstance(valeur, (list, tuple)) and niveau < 5:
        return [nettoie(v, niveau + 1) for v in valeur[:20]]
    if isinstance(valeur, (bool, int, float)) or valeur is None:
        return valeur if not isinstance(valeur, int) or abs(valeur) < 10**12 else texte(valeur)
    return texte(valeur, 1000)


def gravite_mot(valeur, defaut=2) -> int:
    return MOTS.get(str(valeur or "").strip().lower(), defaut)


def gravite_wazuh(niveau) -> int:
    try:
        n = int(niveau)
    except (TypeError, ValueError):
        return 2
    return 4 if n >= 12 else 3 if n >= 8 else 2 if n >= 4 else 1


def dico(valeur) -> dict:
    return valeur if isinstance(valeur, dict) else {}


def lire(type_source: str, donnees) -> dict:
    if not isinstance(donnees, dict) or not donnees:
        raise FormatInconnu("un objet JSON est attendu")
    if type_source == "wazuh":
        regle, mitre = dico(donnees.get("rule")), dico(dico(donnees.get("rule")).get("mitre"))
        if not regle.get("description"):
            raise FormatInconnu("champ rule.description absent : ce n'est pas une alerte Wazuh")
        sortie = {"titre": regle["description"], "gravite": gravite_wazuh(regle.get("level")), "regle": regle.get("id"),
                  "machine": dico(donnees.get("agent")).get("name"), "mitre": mitre.get("id"), "reference": donnees.get("id")}
    elif type_source == "splunk":
        resultat = dico(donnees.get("result"))
        if "sid" not in donnees:
            raise FormatInconnu("champ sid absent : ce n'est pas un webhook Splunk")
        gravite = resultat.get("severity") or resultat.get("urgency") or resultat.get("gravite")
        sortie = {"titre": donnees.get("search_name") or "Recherche Splunk sans nom", "gravite": gravite_mot(gravite),
                  "regle": donnees.get("app"), "machine": resultat.get("host") or resultat.get("dest"),
                  "mitre": resultat.get("mitre") or resultat.get("mitre_technique_id"), "reference": donnees["sid"]}
    else:
        if not donnees.get("titre"):
            raise FormatInconnu("champ titre absent")
        sortie = {c: donnees.get(c) for c in ("titre", "regle", "machine", "mitre", "reference")}
        sortie["gravite"] = gravite_mot(donnees.get("gravite"))
    reference = texte(sortie["reference"], 120)
    if not reference:   # meme contenu = meme alerte
        reference = "auto-" + hashlib.sha256(json.dumps(donnees, sort_keys=True, default=str).encode()).hexdigest()[:32]
    return {"titre": texte(sortie["titre"]), "gravite": sortie["gravite"], "regle": texte(sortie["regle"], 80),
            "machine": texte(sortie["machine"], 120), "mitre": texte(sortie["mitre"], 120), "reference": reference,
            "details": nettoie(donnees)}
