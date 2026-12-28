"""
Cyber Shield 253 - Console
Fichier : modules.py

Les controles du menu. Aucun ne recherche une personne : pas de pseudo, de telephone ni de compte de reseau social.
"""

from __future__ import annotations

import hashlib
import http.client
import ipaddress
import re
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

from cybershield.domaine import reseau
from cybershield.domaine.controle import NOTICE as AVIS_DOMAINE
from cybershield.domaine.controle import controler, nettoyer
from cybershield.domaine.reseau import Panne
from cybershield.printers.demo import fake_printer
from cybershield.printers.report import NOTICE as AVIS_IMPRIMANTES
from cybershield.printers.scanner import scan_printers
from .rapport import Rapport


# ---------------------------------------------------------------- 1. domaine
def domaine(saisie: str) -> Rapport:
    d = controler(saisie)
    r = Rapport("Domaine", d.domaine, avis=AVIS_DOMAINE, niveau=d.note)
    r.resume = f"Note {d.note}, {d.score}/100" if d.note != "?" else "Note non attribuée : une partie n'a pas pu être contrôlée"
    r.info("Noms publics dans les certificats", "liste indisponible pour le moment" if d.noms is None else len(d.noms))
    for c in d.constats:
        r.ajoute(c.gravite, f"{c.titre}. {c.risque}", c.correction)
    for b in d.bons:
        r.ajoute("BON", b)
    for a in d.a_verifier + [f"{n} : ce nom doit-il être visible sur Internet ?" for n in d.sensibles]:
        r.ajoute("VERIFIER", a)
    return r


# ---------------------------------------------------------------- 2 et 3. RDAP (remplacant officiel de whois)
def _rdap(genre: str, valeur: str) -> dict:
    demande = urllib.request.Request(f"https://rdap.org/{genre}/{valeur}", headers={"Accept": "application/rdap+json", "User-Agent": reseau.AGENT})
    try:
        with urllib.request.urlopen(demande, timeout=15) as reponse:
            import json
            r = json.loads(reponse.read(2_000_000))
    except urllib.error.HTTPError as e:
        raise ValueError("Aucune fiche publique. Certains pays, comme .dj, ne la proposent pas toujours." if e.code in (400, 404) else
                         "Le service public ne répond pas, réessayez plus tard.") from e
    except (OSError, ValueError, http.client.HTTPException) as e:
        raise Panne(str(e)) from e
    if not isinstance(r, dict):
        raise Panne("réponse inattendue")
    return r


def _nom(fiche: dict, role: str) -> str:
    """Nom d'une organisation. Les particuliers ne sont jamais affiches."""
    for e in fiche.get("entities") or []:
        if role in (e.get("roles") or []):
            carte = {ligne[0]: ligne[3] for ligne in ((e.get("vcardArray") or [None, []])[1] or []) if len(ligne) > 3}
            if role == "registrar" or carte.get("kind") in ("org", "group"):
                return str(carte.get("fn") or "")
    return ""


def proprietaire(saisie: str) -> Rapport:
    nom = nettoyer(saisie)
    f = _rdap("domain", nom)
    dates = {e.get("eventAction"): str(e.get("eventDate", ""))[:10] for e in f.get("events") or []}
    r = Rapport("Fiche d'un domaine", nom, avis="Fiche publique RDAP. Les coordonnées de particuliers ne sont pas affichées.")
    r.info("Bureau d'enregistrement", _nom(f, "registrar"))
    r.info("Créé le", dates.get("registration"))
    r.info("Expire le", dates.get("expiration"))
    r.info("Serveurs DNS", ", ".join(str(n.get("ldhName", "")).lower() for n in (f.get("nameservers") or [])[:6]))
    r.info("DNSSEC", "activé" if (f.get("secureDNS") or {}).get("delegationSigned") else "non activé")
    from datetime import date
    try:
        reste = (date.fromisoformat(dates.get("expiration", "")) - date.today()).days
        if reste < 30:
            r.ajoute("ELEVEE", f"Le domaine expire dans {max(0, reste)} jours.", "Le renouveler maintenant pour ne pas le perdre.")
    except ValueError:
        pass
    try:
        age = (date.today() - date.fromisoformat(dates.get("registration", ""))).days
        if age < 60:
            r.ajoute("VERIFIER", f"Domaine très récent ({age} jours). Les sites de phishing utilisent souvent des domaines récents.")
    except ValueError:
        pass
    if any("transfer prohibited" in str(s) for s in f.get("status") or []):
        r.ajoute("BON", "Le transfert du domaine est verrouillé.")
    r.resume = "Fiche trouvée"
    return r


def adresse_ip(saisie: str) -> Rapport:
    try:
        ip = ipaddress.ip_address(saisie.strip())
    except ValueError:
        raise ValueError("Écrivez une adresse IP, par exemple 1.1.1.1.") from None
    if not ip.is_global:
        raise ValueError(f"{ip} est une adresse privée ou réservée : elle n'a pas de propriétaire public.")
    f = _rdap("ip", str(ip))
    r = Rapport("Adresse IP", str(ip), resume="Réseau trouvé", avis="La fiche indique à qui le réseau appartient. Elle ne dit pas qui utilise l'adresse.")
    r.info("Réseau", f.get("name"))
    r.info("Organisation", _nom(f, "registrant"))
    r.info("Plage", f"{f.get('startAddress', '')} à {f.get('endAddress', '')}")
    r.info("Pays déclaré", f.get("country"))
    inverse = [n.rstrip(".") for n in _calme(ip.reverse_pointer)]
    r.info("Nom inverse", ", ".join(inverse[:3]))
    return r


def _calme(nom: str) -> list[str]:
    try:
        return reseau.dns(nom, "PTR") or []
    except Panne:
        return []


# ---------------------------------------------------------------- 4. lien suspect
MARQUES = {"paypal": "paypal.com", "microsoft": "microsoft.com", "office365": "office.com", "google": "google.com", "apple": "apple.com", "icloud": "icloud.com",
           "facebook": "facebook.com", "instagram": "instagram.com", "whatsapp": "whatsapp.com", "netflix": "netflix.com", "amazon": "amazon.com", "linkedin": "linkedin.com",
           "dhl": "dhl.com", "westernunion": "westernunion.com", "github": "github.com", "djiboutitelecom": "djiboutitelecom.dj"}
OFFICIELS = {"microsoftonline.com", "office.com", "live.com", "googleapis.com", "googleusercontent.com", "whatsapp.net", "paypalobjects.com",
             "githubusercontent.com", "amazonaws.com", "facebookmail.com", "linkedin.cn", "icloud-content.com", "dhl.de"}
COURTS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy", "ow.ly", "shorturl.at", "rebrand.ly", "lnkd.in"}
SOUS_NIVEAUX = {"com", "co", "gov", "gouv", "org", "net", "edu", "ac"}
PIEGES = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "$": "s"})


def _principal(hote: str) -> str:
    p = hote.split(".")
    return ".".join(p[-3:] if len(p) > 2 and p[-2] in SOUS_NIVEAUX and len(p[-1]) == 2 else p[-2:])


def _ecart(a: str, b: str) -> int:
    ligne = list(range(len(b) + 1))
    for i, x in enumerate(a, 1):
        ligne, avant = [i], ligne
        for j, y in enumerate(b, 1):
            ligne.append(min(avant[j] + 1, ligne[-1] + 1, avant[j - 1] + (x != y)))
    return ligne[-1]


def desamorce(lien: str) -> str:
    """Le lien n'est plus cliquable dans le rapport."""
    return re.sub(r"^http", "hxxp", lien, flags=re.I).replace(".", "[.]")


def lien(saisie: str) -> Rapport:
    texte = "".join(saisie.split())
    if not re.match(r"[a-z][a-z0-9+.-]*://", texte, re.I):
        texte = "http://" + texte
        sans_protocole = True
    else:
        sans_protocole = False
    try:
        u = urllib.parse.urlsplit(texte)
        hote, port = (u.hostname or "").rstrip("."), u.port
    except ValueError:
        raise ValueError("Ce lien est mal écrit.") from None
    if u.scheme.lower() not in ("http", "https") or not hote or ("." not in hote and ":" not in hote):
        raise ValueError("Collez un lien qui commence par http:// ou https://.")
    r = Rapport("Lien suspect", desamorce(texte)[:200], avis="Le lien n'a pas été ouvert. Une absence d'alerte ne prouve pas qu'il est sûr : en cas de doute, tapez vous-même l'adresse du site.")
    vrai = _principal(hote)
    r.info("Site réellement ouvert", desamorce(vrai))
    try:
        ipaddress.ip_address(hote)
        r.ajoute("ELEVEE", "Le lien utilise une adresse IP au lieu d'un nom.", "Ne pas ouvrir.")
    except ValueError:
        pass
    if "@" in u.netloc:
        r.ajoute("ELEVEE", "Le signe @ cache le vrai site : tout ce qui est avant ne compte pas.", "Ne pas ouvrir.")
    if "xn--" in hote or not hote.isascii():
        try:
            lisible = hote.encode("ascii").decode("idna") if hote.isascii() else hote
        except UnicodeError:
            lisible = hote
        alphabets = {unicodedata.name(c, "?").split()[0] for c in lisible if c.isalpha()}
        if alphabets - {"LATIN"}:
            r.ajoute("ELEVEE", "Le nom contient des lettres d'un autre alphabet qui imitent des lettres normales.", "Ne pas ouvrir.")
        else:
            r.ajoute("VERIFIER", "Le nom contient des lettres accentuées : comparez-le avec le vrai site.")
    if vrai in COURTS:
        r.ajoute("MOYENNE", "Lien raccourci : on ne voit pas la vraie destination.", "Demander le lien complet à l'expéditeur.")
    base = vrai.split(".")[0]
    for marque, officiel in MARQUES.items():
        nom_officiel = officiel.split(".")[0]
        if base == nom_officiel or vrai in OFFICIELS:
            break
        imite = base.translate(PIEGES).replace("rn", "m").replace("vv", "w")
        morceaux = re.split(r"[.-]", hote)
        if vrai not in COURTS and (marque in morceaux or (len(marque) > 5 and marque in hote) or imite == marque or (len(marque) > 5 and _ecart(base, marque) == 1)):
            r.ajoute("ELEVEE", f"Le lien imite « {marque} », mais il ouvre {desamorce(vrai)}.", f"Ne pas ouvrir. Le site officiel est {officiel}.")
            break
    if hote.count(".") >= 4:
        r.ajoute("MOYENNE", "Beaucoup de sous-domaines : c'est souvent fait pour cacher le vrai nom.", "Lire seulement la fin du nom, juste avant le premier « / ».")
    if u.scheme.lower() == "http" and not sans_protocole:
        r.ajoute("MOYENNE", "Le lien n'est pas protégé par HTTPS.", "Ne jamais y écrire de mot de passe.")
    if port not in (None, 80, 443):
        r.ajoute("MOYENNE", f"Le lien utilise un port inhabituel ({port}).", "Vérifier avec l'expéditeur.")
    if re.search(r"\.(exe|scr|js|vbs|bat|cmd|msi|apk|iso|lnk|hta|ps1|jar|docm|xlsm)$", u.path, re.I):
        r.ajoute("ELEVEE", "Le lien télécharge un fichier qui peut lancer un programme.", "Ne pas ouvrir le fichier.")
    if re.search(r"login|connexion|verif|secure|compte|account|password|motdepasse|facture|invoice|update|suspend|bloqu", hote + u.path, re.I):
        r.ajoute("VERIFIER", "Le lien contient des mots souvent utilisés pour presser la victime.")
    niveaux = [x[0] for x in r.lignes]
    r.niveau = next((n for n in ("ELEVEE", "MOYENNE", "VERIFIER") if n in niveaux), "BON")
    r.resume = {"ELEVEE": "Risque élevé : n'ouvrez pas ce lien", "MOYENNE": "Prudence", "VERIFIER": "À vérifier", "BON": "Aucun signe suspect trouvé"}[r.niveau]
    return r


# ---------------------------------------------------------------- 5. mot de passe
def mot_de_passe(secret: str) -> Rapport:
    """Seuls les 5 premiers caracteres de l'empreinte SHA-1 partent sur Internet, jamais le mot de passe."""
    if not secret:
        raise ValueError("Aucun mot de passe écrit.")
    empreinte = hashlib.sha1(secret.encode("utf-8"), usedforsecurity=False).hexdigest().upper()
    demande = urllib.request.Request(f"https://api.pwnedpasswords.com/range/{empreinte[:5]}", headers={"User-Agent": reseau.AGENT, "Add-Padding": "true"})
    try:
        with urllib.request.urlopen(demande, timeout=10) as reponse:
            lignes = reponse.read(3_000_000).decode("ascii", "replace").splitlines()
    except (OSError, http.client.HTTPException) as e:
        raise Panne(str(e)) from e
    fois = next((int(n) for s, _, n in (x.strip().partition(":") for x in lignes) if s == empreinte[5:] and n.isdigit()), 0)
    r = Rapport("Mot de passe", "(jamais affiché ni enregistré)", avis="Source : Pwned Passwords, de Have I Been Pwned. Le mot de passe n'a pas quitté votre ordinateur.")
    if fois:
        r.niveau, r.resume = "ELEVEE", f"Ce mot de passe a fuité {fois:,} fois".replace(",", " ")
        r.ajoute("ELEVEE", "Les attaquants l'ont déjà dans leurs listes.", "Le changer partout où vous l'utilisez, avec un mot de passe différent par site.")
    else:
        r.niveau, r.resume = "BON", "Ce mot de passe n'est pas dans les fuites connues"
    if len(secret) < 12:
        r.ajoute("MOYENNE", "Il fait moins de 12 caractères.", "Utiliser une phrase de plusieurs mots ou un gestionnaire de mots de passe.")
    r.ajoute("VERIFIER", "La double authentification est-elle activée sur ce compte ?")
    return r


# ---------------------------------------------------------------- 6. fichier suspect
SIGNATURES = [(b"MZ", "programme Windows"), (b"\x7fELF", "programme Linux"), (b"%PDF", "PDF"), (b"PK\x03\x04", "archive ZIP ou document Office"),
              (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ancien document Office ou installeur MSI"), (b"\x89PNG", "image PNG"), (b"\xff\xd8\xff", "image JPEG"),
              (b"GIF8", "image GIF"), (b"Rar!", "archive RAR"), (b"7z\xbc\xaf\x27\x1c", "archive 7z"), (b"#!", "script"), (b"L\x00\x00\x00\x01\x14\x02\x00", "raccourci Windows")]
DOUX = {"pdf", "png", "jpg", "jpeg", "gif", "txt", "doc", "docx", "xls", "xlsx", "csv", "mp4"}
LANCEURS = {"exe", "scr", "js", "vbs", "bat", "cmd", "msi", "apk", "iso", "lnk", "hta", "ps1", "jar", "sh", "com", "pif"}
ATTENDUS = {"PDF": {"pdf"}, "image PNG": {"png"}, "image JPEG": {"jpg", "jpeg"}, "image GIF": {"gif"}}


def fichier(saisie: str) -> Rapport:
    chemin = Path(saisie.strip().strip("'\"").replace("\\ ", " ")).expanduser()
    if not chemin.is_file():
        raise ValueError("Fichier introuvable. Vous pouvez glisser le fichier dans le terminal.")
    somme, taille, tete, trouve = hashlib.sha256(), 0, b"", set()
    fin = b""
    with chemin.open("rb") as f:
        while bloc := f.read(1 << 20):
            tete = tete or bloc[:16]
            somme.update(bloc)
            taille += len(bloc)
            if tete.startswith(b"%PDF"):
                trouve |= set(re.findall(rb"/(JavaScript|JS|Launch|OpenAction|EmbeddedFile)\b", fin + bloc))
                fin = bloc[-20:]
    genre = next((n for s, n in SIGNATURES if tete.startswith(s)), "type non reconnu")
    suffixes = [s[1:].lower() for s in chemin.suffixes]
    ext = suffixes[-1] if suffixes else ""
    r = Rapport("Fichier suspect", chemin.name, avis="Le fichier a été lu, jamais ouvert ni envoyé. Ce contrôle n'est pas un antivirus.")
    r.info("Taille", f"{taille:,} octets".replace(",", " "))
    r.info("Vrai type", genre)
    r.info("SHA-256", somme.hexdigest())
    r.info("Chercher l'empreinte", f"https://www.virustotal.com/gui/file/{somme.hexdigest()}")
    if len(suffixes) > 1 and suffixes[-2] in DOUX and ext in LANCEURS:
        r.ajoute("ELEVEE", f"Double extension : il se présente comme .{suffixes[-2]} mais c'est un .{ext}.", "Ne pas ouvrir.")
    elif ext in LANCEURS or genre.startswith("programme"):
        r.ajoute("MOYENNE", "Ce fichier peut lancer un programme.", "L'ouvrir seulement si vous connaissez sa source.")
    if genre.startswith("programme") and ext in DOUX:
        r.ajoute("ELEVEE", f"Un programme est caché derrière l'extension .{ext}.", "Ne pas ouvrir.")
    elif genre in ATTENDUS and ext and ext not in ATTENDUS[genre]:
        r.ajoute("MOYENNE", f"L'extension .{ext} ne correspond pas au vrai type ({genre}).", "Vérifier avec l'expéditeur.")
    if genre.startswith("archive ZIP"):
        try:
            with zipfile.ZipFile(chemin) as z:
                noms = z.infolist()[:5000]
                if any(i.filename.lower().endswith("vbaproject.bin") for i in noms):
                    r.ajoute("ELEVEE", "Le document contient des macros.", "Ne pas activer le contenu.")
                if any(i.filename.rsplit(".", 1)[-1].lower() in LANCEURS for i in noms):
                    r.ajoute("MOYENNE", "L'archive contient un programme ou un script.", "Ne pas le lancer.")
                if any(i.flag_bits & 1 for i in noms):
                    r.ajoute("VERIFIER", "L'archive est protégée par un mot de passe : un antivirus ne peut pas la lire.")
        except (zipfile.BadZipFile, OSError, ValueError, NotImplementedError):
            r.ajoute("VERIFIER", "L'archive est abîmée ou inhabituelle.")
    if trouve & {b"JavaScript", b"JS", b"Launch"}:
        r.ajoute("ELEVEE", "Le PDF contient du code qui peut se lancer à l'ouverture.", "Ne pas l'ouvrir sur votre PC.")
    elif trouve & {b"EmbeddedFile"}:
        r.ajoute("MOYENNE", "Le PDF contient un autre fichier.", "Ne pas ouvrir la pièce jointe.")
    niveaux = [x[0] for x in r.lignes]
    r.niveau = next((n for n in ("ELEVEE", "MOYENNE", "VERIFIER") if n in niveaux), "BON")
    r.resume = {"ELEVEE": "Risque élevé : n'ouvrez pas ce fichier", "MOYENNE": "Prudence", "VERIFIER": "À vérifier", "BON": "Aucun signe suspect trouvé"}[r.niveau]
    return r


# ---------------------------------------------------------------- 7. imprimantes
def imprimantes(saisie: str, accord: str) -> Rapport:
    if saisie.strip().lower() == "demo":
        with fake_printer() as ports:
            s = scan_printers(["127.0.0.1"], "démonstration", ports)
    else:
        s = scan_printers([saisie.strip()], accord)
    r = Rapport("Imprimantes", s.targets, avis=AVIS_IMPRIMANTES)
    r.info("Accord donné par", s.consent)
    r.info("Adresses contrôlées", s.hosts)
    pire = ""
    for p in s.printers:
        r.info(f"Note {p.grade}", f"{p.host}, {p.model}")
        pire = max(pire, p.grade)
        for f in p.findings:
            r.ajoute(f.severity, f"{p.host} : {f.title}", f.fix)
        for a in p.advisories:
            r.ajoute("VERIFIER", f"{p.host} : {a[2]}. {a[3]}")
    r.niveau = pire or "VERIFIER"
    r.resume = f"{len(s.printers)} imprimante(s) trouvée(s)" + (f", note la plus basse : {pire}" if pire else "")
    return r
