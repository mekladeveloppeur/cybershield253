"""
Cyber Shield 253 - Module Domaine
Fichier : controle.py

Transforme les lectures publiques en constats, en note et en corrections.
"""

from __future__ import annotations

import re
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone

from . import reseau
from .reseau import Panne

LABELS = {"ELEVEE": "Élevée", "MOYENNE": "Moyenne", "FAIBLE": "Faible"}
RANG = {"ELEVEE": 3, "MOYENNE": 2, "FAIBLE": 1}
SPF_PROPOSE = "v=spf1 include:votre-fournisseur -all"
# code : (gravite, points, constat, risque, correction)
REGLES = {
    "spf-absent": ("ELEVEE", 20, "Aucune règle SPF", "N'importe quel serveur peut envoyer des e-mails avec votre nom de domaine.",
                   f"Publier un enregistrement TXT, par exemple « {SPF_PROPOSE} »."),
    "spf-double": ("ELEVEE", 20, "Plusieurs règles SPF", "Avec deux règles, les messageries considèrent que SPF est en erreur.",
                   "Fusionner les règles dans un seul enregistrement TXT."),
    "spf-ouvert": ("ELEVEE", 25, "SPF autorise tout Internet (+all)", "La règle existe mais ne protège pas.", "Remplacer « +all » par « -all »."),
    "spf-neutre": ("MOYENNE", 10, "SPF ne refuse pas les faux expéditeurs", "La règle ne dit pas quoi faire des serveurs inconnus.",
                   "Terminer la règle par « ~all » ou « -all »."),
    "spf-long": ("MOYENNE", 8, "SPF demande plus de 10 recherches DNS", "Au-delà de 10, les messageries considèrent que SPF est en erreur.",
                 "Retirer les « include » des services que vous n'utilisez plus."),
    "dmarc-absent": ("ELEVEE", 25, "Aucune règle DMARC", "Un faux e-mail à votre nom peut arriver chez vos clients, et vous ne le saurez pas.",
                     "Publier un TXT sur _dmarc avec « v=DMARC1; p=none; rua=mailto:vous@votre-domaine », puis passer à p=quarantine et p=reject."),
    "dmarc-double": ("ELEVEE", 25, "Plusieurs règles DMARC", "Avec deux règles, les messageries les ignorent toutes.", "Garder un seul enregistrement DMARC."),
    "dmarc-observe": ("MOYENNE", 12, "DMARC observe mais ne bloque pas (p=none)", "Les faux e-mails sont signalés, mais ils arrivent quand même.",
                      "Lire les rapports, puis passer à p=quarantine et enfin à p=reject."),
    "dmarc-partiel": ("FAIBLE", 4, "DMARC protège seulement une partie des e-mails", "Le réglage pct est inférieur à 100.", "Retirer « pct » ou le mettre à 100."),
    "dmarc-muet": ("FAIBLE", 3, "DMARC n'envoie aucun rapport", "Vous ne savez pas qui utilise votre nom.", "Ajouter « rua=mailto:… » avec une adresse que vous lisez."),
    "https-absent": ("ELEVEE", 25, "Le site n'a pas de HTTPS", "Tout ce que vos visiteurs écrivent peut être lu ou modifié.",
                     "Installer un certificat, gratuit avec Let's Encrypt."),
    "certificat": ("ELEVEE", 25, "Le certificat du site est refusé", "Les navigateurs affichent une alerte à vos visiteurs.",
                   "Renouveler le certificat, vérifier le nom du site et la chaîne complète."),
    "certificat-fin": ("MOYENNE", 8, "Le certificat expire dans moins de 15 jours", "Le site affichera une alerte à cette date.",
                       "Renouveler maintenant et vérifier le renouvellement automatique."),
    "http-ouvert": ("MOYENNE", 10, "Le site s'ouvre aussi sans HTTPS", "Un visiteur peut rester sur la version non protégée sans le savoir.",
                    "Rediriger automatiquement HTTP vers HTTPS."),
    "tls-ancien": ("FAIBLE", 6, "Le site accepte une ancienne version de TLS", "TLS 1.0 et 1.1 sont dépassés.", "Garder seulement TLS 1.2 et TLS 1.3."),
    "hsts-absent": ("FAIBLE", 4, "HSTS n'est pas activé", "Le navigateur ne sait pas qu'il doit toujours utiliser HTTPS.",
                    "Ajouter l'en-tête Strict-Transport-Security."),
}
SELECTEURS = ("google", "selector1", "selector2", "default", "k1", "k2", "s1", "s2", "mail", "dkim", "zoho", "protonmail")
SENSIBLES = re.compile(r"(^|[.-])(admin|test|dev|staging|preprod|demo|old|ancien|backup|vpn|intranet|phpmyadmin|cpanel|jenkins|gitlab|db|sql)\d*([.-]|$)")
NOTICE = ("Lecture d'informations publiques seulement : aucune attaque et aucun mot de passe essayé. "
          "Une bonne note ne garantit pas l'absence de faille et ne remplace pas un test d'intrusion.")


@dataclass
class Constat:
    code: str
    gravite: str
    points: int
    titre: str
    risque: str
    correction: str
    partie: str

    @property
    def libelle(self) -> str:
        return LABELS[self.gravite]


@dataclass
class Resultat:
    domaine: str
    date: str
    constats: list[Constat] = field(default_factory=list)
    bons: list[str] = field(default_factory=list)
    a_verifier: list[str] = field(default_factory=list)      # ni bon ni mauvais, sans points
    mail: bool = False                                       # partie reellement controlee
    web: bool = False
    noms: list[str] | None = None                            # None : liste indisponible
    sensibles: list[str] = field(default_factory=list)

    @property
    def score(self) -> int:
        return max(0, 100 - sum(c.points for c in self.constats))

    @property
    def note(self) -> str:
        """Pas de note si une des deux parties n'a pas pu etre controlee : elle serait trompeuse."""
        if not (self.mail and self.web):
            return "?"
        return next(n for seuil, n in ((90, "A"), (75, "B"), (60, "C"), (40, "D"), (0, "F")) if self.score >= seuil)

    def ajoute(self, code: str, partie: str) -> None:
        self.constats.append(Constat(code, *REGLES[code], partie))


def nettoyer(saisie: str) -> str:
    """Nom de domaine en ASCII, ou ValueError. Une adresse de site ou un e-mail collé est accepté."""
    texte = re.sub(r"^[a-z][a-z0-9+.-]*://", "", saisie.strip().lower())
    texte = re.split(r"[/?#]", texte)[0].rsplit("@", 1)[-1].split(":")[0].strip(".")
    if texte.startswith("www."):
        texte = texte[4:]
    try:
        texte = texte.encode("idna").decode("ascii")
    except UnicodeError:
        texte = ""
    if len(texte) > 200 or not re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})", texte):
        raise ValueError("Écrivez un nom de domaine, par exemple mon-entreprise.dj.")
    if texte.rsplit(".", 1)[-1] in ("local", "localhost", "internal", "test", "example", "invalid", "onion", "arpa", "lan"):
        raise ValueError("Ce nom n'existe pas sur Internet.")
    return texte


# ---------------------------------------------------------------- e-mails
def _spf_recherches(regle: str, vus: set[str], reste: int = 12) -> int:
    """Nombre de recherches DNS demandees par la regle, en suivant les include (arret apres 11)."""
    total = 0
    for terme in regle.lower().split()[1:]:
        terme = terme.lstrip("+-~?")
        if re.match(r"(a|mx|ptr)([:/]|$)|exists:", terme):
            total += 1
        m = re.match(r"(?:include:|redirect=)([a-z0-9._-]+)$", terme)
        if m:
            total += 1
            if m[1] not in vus and total <= 10 and reste > 0:
                vus.add(m[1])
                suite = [t for t in reseau.dns(m[1], "TXT") or [] if t.lower().startswith("v=spf1")]
                total += _spf_recherches(suite[0], vus, reste - 1) if suite else 0
        if total > 10:
            break
    return total


def _dmarc(domaine: str) -> tuple[list[str], str]:
    """Regle du domaine, sinon celle du domaine parent."""
    parties = domaine.split(".")
    for i in range(max(1, len(parties) - 1)):
        nom = ".".join(parties[i:])
        trouve = [t for t in reseau.dns(f"_dmarc.{nom}", "TXT") or [] if re.match(r"v\s*=\s*dmarc1\b", t, re.I)]
        if trouve:
            return trouve, nom if i else ""
    return [], ""


def controler_mail(r: Resultat) -> None:
    textes = reseau.dns(r.domaine, "TXT") or []
    recoit = [m for m in reseau.dns(r.domaine, "MX") or [] if m.split()[-1] != "."]
    spf = [t for t in textes if re.match(r"v=spf1(\s|$)", t, re.I)]
    dmarc, herite = _dmarc(r.domaine)
    if not spf:
        r.ajoute("spf-absent", "E-mails")
    elif len(spf) > 1:
        r.ajoute("spf-double", "E-mails")
    else:
        fin = re.search(r"(?:^|\s)([+~?-]?)all(?:\s|$)", spf[0], re.I)
        if fin and fin[1] in ("", "+"):
            r.ajoute("spf-ouvert", "E-mails")
        elif (fin and fin[1] == "?") or (not fin and "redirect=" not in spf[0].lower()):
            r.ajoute("spf-neutre", "E-mails")
        else:
            r.bons.append("SPF limite les serveurs qui peuvent envoyer vos e-mails.")
        try:
            if _spf_recherches(spf[0], {r.domaine}) > 10:
                r.ajoute("spf-long", "E-mails")
        except Panne:
            r.a_verifier.append("Le nombre de recherches SPF n'a pas pu être compté.")
    if not dmarc:
        r.ajoute("dmarc-absent", "E-mails")
    elif len(dmarc) > 1:
        r.ajoute("dmarc-double", "E-mails")
    else:
        regle = {k.strip().lower(): v.strip() for k, _, v in (p.partition("=") for p in dmarc[0].split(";")) if v}
        politique = ((regle.get("sp") if herite else None) or regle.get("p", "none")).lower()
        if politique in ("quarantine", "reject"):
            r.bons.append("DMARC demande de bloquer ou d'isoler les faux e-mails.")
            if regle.get("pct", "100").isdigit() and int(regle.get("pct", "100")) < 100:
                r.ajoute("dmarc-partiel", "E-mails")
        else:
            r.ajoute("dmarc-observe", "E-mails")
        if "rua" not in regle:
            r.ajoute("dmarc-muet", "E-mails")
        if herite:
            r.a_verifier.append(f"La règle DMARC vient de {herite}. Seul le propriétaire de ce domaine peut la changer.")
    r.mail = True
    if not recoit:
        r.a_verifier.append("Ce domaine ne reçoit pas d'e-mails. S'il n'en envoie pas non plus, publiez « v=spf1 -all » et DMARC avec p=reject.")
        return
    cles = 0
    with ThreadPoolExecutor(max_workers=6) as pool:
        for reponse in pool.map(lambda s: _calme(reseau.dns, f"{s}._domainkey.{r.domaine}", "TXT"), SELECTEURS):
            cles += any(re.search(r"(^|;)\s*p=[A-Za-z0-9+/]", t) for t in reponse or [])
    if cles:
        r.bons.append("Une signature DKIM a été trouvée.")
    else:
        r.a_verifier.append("DKIM n'a pas été trouvé avec les noms habituels. Vérifiez dans votre messagerie que la signature est activée.")


def _calme(fonction, *args):
    try:
        return fonction(*args)
    except Panne:
        return None


# ---------------------------------------------------------------- site web
def controler_web(r: Resultat, contexte=None) -> None:
    nom, ips = r.domaine, reseau.adresses(r.domaine)
    if not ips:
        nom, ips = "www." + r.domaine, reseau.adresses("www." + r.domaine)
    if not ips:
        r.a_verifier.append("Aucun site web public n'a été trouvé pour ce domaine.")
        r.web = True
        return
    ip = ips[0]
    simple = None
    simple_connu = True
    try:
        simple = reseau.http_simple(nom, ip)
    except Panne:
        simple_connu = False
    try:
        sur = reseau.https(nom, ip, contexte=contexte)
    except Panne:
        if simple is None:
            r.a_verifier.append("Le site web n'a pas répondu à notre serveur. Il est peut-être arrêté, ou il bloque les visites automatiques.")
            return
        r.a_verifier.append("Le site n'a pas répondu en HTTPS. Vérifiez avec votre navigateur.")
        return
    if sur["etat"] == "ferme" and simple is None:
        r.a_verifier.append("Aucun site web ne répond à cette adresse.")
        r.web = simple_connu
        return
    r.web = True
    if sur["etat"] == "ferme":
        r.ajoute("https-absent", "Site web")
        return
    if sur["etat"] == "certificat":
        r.ajoute("certificat", "Site web")
        r.constats[-1].risque += {10: " Il a expiré.", 18: " Il n'est pas signé par une autorité reconnue.", 62: " Il ne correspond pas au nom du site."}.get(sur.get("code"), "")
    else:
        r.bons.append(f"Le site utilise HTTPS avec un certificat valide ({sur['tls'].replace('v', ' ')}).")
        if sur["fin"] and sur["fin"] - time.time() < 15 * 86400:
            r.ajoute("certificat-fin", "Site web")
        if sur["entetes"] is None:
            r.a_verifier.append("La page d'accueil n'a pas pu être lue en HTTPS.")
        elif re.search(r"max-age\s*=\s*\"?[1-9]", sur["entetes"].get("strict-transport-security", ""), re.I):
            r.bons.append("HSTS oblige le navigateur à utiliser HTTPS.")
        else:
            r.ajoute("hsts-absent", "Site web")
    if simple is not None:
        code, entetes = simple
        if 300 <= code < 400 and entetes.get("location", "").lower().startswith("https:"):
            r.bons.append("Le site redirige HTTP vers HTTPS.")
        elif 200 <= code < 300:
            r.ajoute("http-ouvert", "Site web")
        else:
            r.a_verifier.append("La redirection de HTTP vers HTTPS n'a pas pu être confirmée.")
    if reseau.ancien_tls(nom, ip):
        r.ajoute("tls-ancien", "Site web")


def controler_noms(r: Resultat) -> None:
    try:
        r.noms = reseau.sous_domaines(r.domaine)
    except Panne:
        return
    r.sensibles = [n for n in r.noms if SENSIBLES.search(n[: -len(r.domaine) - 1])][:20]


def controler(saisie: str, contexte=None) -> Resultat:
    """ValueError si le nom est invalide ou n'existe pas, Panne si le DNS ne repond pas."""
    domaine = nettoyer(saisie)
    if reseau.dns(domaine, "NS") is None:
        raise ValueError(f"Le domaine {domaine} n'existe pas.")
    parties = [Resultat(domaine, datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")) for _ in range(3)]
    with ThreadPoolExecutor(max_workers=3) as pool:
        taches = [pool.submit(controler_mail, parties[0]), pool.submit(controler_web, parties[1], contexte), pool.submit(controler_noms, parties[2])]
        for tache, partie, texte in zip(taches, parties, ("La protection des e-mails", "Le site web", "La liste des noms")):
            try:
                tache.result()
            except Panne:
                partie.constats, partie.bons, partie.mail, partie.web = [], [], False, False
                partie.a_verifier = [f"{texte} n'a pas pu être contrôlé : le DNS n'a pas répondu. Réessayez."]
    r = parties[0]
    r.constats = sorted(r.constats + parties[1].constats, key=lambda c: (-RANG[c.gravite], -c.points))
    r.bons += parties[1].bons
    r.a_verifier += parties[1].a_verifier + parties[2].a_verifier
    r.web, r.noms, r.sensibles = parties[1].web, parties[2].noms, parties[2].sensibles
    return r


def en_dict(r: Resultat, version: str) -> dict:
    return {"outil": "Cyber Shield 253", "version": version, "module": "domaine", "domaine": r.domaine, "date": r.date, "note": r.note,
            "score": r.score if r.note != "?" else None, "constats": [vars(c) for c in r.constats], "bons_points": r.bons,
            "a_verifier": r.a_verifier, "noms_publics": r.noms, "noms_a_verifier": r.sensibles, "avertissement": NOTICE}
