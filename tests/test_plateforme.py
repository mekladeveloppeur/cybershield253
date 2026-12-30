"""Actualites, administration, console SOC et integrations."""

import io
import json
import os
import re
import subprocess
import sys
import threading
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

pytest.importorskip("django")

from django.contrib.auth.models import User
from django.core.files.uploadedfile import SimpleUploadedFile
from django.core.management import call_command
from django.test import Client
from django.utils import timezone

from django_otp import DEVICE_ID_SESSION_KEY
from django_otp.oath import totp
from django_otp.plugins.otp_static.models import StaticToken
from django_otp.plugins.otp_totp.models import TOTPDevice

from cybershield.web import securite
from cybershield.web.contenu import veille
from cybershield.web.contenu.models import Article, Image, Projet, rendre
from cybershield.web.soc import formats, views as soc
from cybershield.web.soc.models import Alerte, Source

pytestmark = pytest.mark.django_db
RACINE = Path(__file__).resolve().parent.parent
MDP = "Un-long-secret-2026"
WAZUH = {"id": "1766800000.42", "timestamp": "2026-12-27T02:00:00+0300", "location": "/var/log/auth.log",
         "rule": {"id": "5763", "level": 10, "description": "sshd: brute force", "mitre": {"id": ["T1110"]}},
         "agent": {"id": "001", "name": "srv-paie", "ip": "10.0.0.5"}, "data": {"srcip": "203.0.113.9"},
         "full_log": "Dec 27 carte 4111111111111111 cvv=123"}
SPLUNK = {"sid": "scheduler_admin_1", "search_name": "Échecs SSH", "app": "search", "owner": "admin",
          "results_link": "http://splunk.local/x", "result": {"host": "web-1", "severity": "critical", "count": "52"}}


@pytest.fixture(autouse=True)
def limites():
    for l in (soc.par_source, soc.mauvais_jetons, securite.essais_connexion):
        l.passages.clear()


def confirmer(client, utilisateur):
    """Donne le second facteur a la session."""
    appareil = TOTPDevice.objects.create(user=utilisateur, name="essai", confirmed=True)
    session = client.session
    session[DEVICE_ID_SESSION_KEY] = appareil.persistent_id
    session.save()
    return appareil


@pytest.fixture
def chef(client):
    User.objects.create_superuser("chef", "", MDP)
    assert client.login(username="chef", password=MDP)
    confirmer(client, User.objects.get(username="chef"))
    return client


def source(type_source="wazuh"):
    s = Source(nom=type_source, type=type_source)
    jeton = s.nouveau_jeton()
    s.save()
    return s, jeton


def envoyer(jeton, donnees, **entetes):
    return Client().post("/api/alertes/", json.dumps(donnees), content_type="application/json",
                         headers={"Authorization": f"Bearer {jeton}", **entetes})


# --------------------------------------------------------------- contenu

def test_pages_publiques(client):
    for page in ("/", "/actualites/", "/projets/", "/equipe/", "/audit/", "/soc/", "/cartes", "/actualites/flux.xml",
                 *(a.get_absolute_url() for a in Article.objects.all()), *(p.get_absolute_url() for p in Projet.objects.all())):
        reponse = client.get(page)
        assert reponse.status_code == 200, page
        assert "unsafe-inline" not in reponse.headers["Content-Security-Policy"].split("script-src")[1].split(";")[0]
        assert not re.search(r"<script(?![^>]*src=)", reponse.content.decode()), page
    assert client.get("/actualites/?categorie=inconnue&page=999").status_code == 200
    assert client.get("/nimporte/").status_code == 404


def test_projets_de_depart():
    assert list(Projet.objects.values_list("slug", flat=True)) == ["audit-de-projet-logiciel", "protection-des-donnees-de-carte",
                                                                  "controle-des-imprimantes", "domaine-et-console", "bouclier-rancon"]


def test_cartes_contact_et_liens_retires(client):
    from cybershield.web.contenu.models import Membre
    Membre.objects.create(nom="Membre Cache", role="Pentest")
    accueil = client.get("/").content.decode()
    assert accueil.count('class="carte') == 5 and "Projet sur GitHub" in accueil and "/images/" in accueil
    for page in ("/", "/actualites/", "/projets/", "/equipe/", "/soc/", "/audit/", "/cartes"):
        html = client.get(page).content.decode()
        assert html.count('href="mailto:cybershield253@gmail.com"') == 2, page
        assert html.count('href="https://wa.me/mekla_boy"') == 3 + (page == "/"), page
        assert "Conçu à Djibouti par l'équipe Cyber Shield 253." in html, page
        assert not any(m in html for m in ("cyberpcmekla", "flux.xml", "Administration", "version 0.")), page
    equipe = client.get("/equipe/").content.decode()
    assert "Chef d&#x27;équipe" in equipe and "Membre Cache" not in equipe
    Article.objects.create(titre="Sans photo", resume="r", categorie="alerte", publie=True)
    assert "couvertures/alerte.svg" in client.get("/actualites/").content.decode()
    assert client.get("/static/couvertures/alerte.svg").status_code == 200


def test_brouillon_et_date_future_invisibles(client):
    Article.objects.create(titre="Secret brouillon", resume="r")
    Article.objects.create(titre="Secret futur", resume="r", publie=True, date=timezone.now() + timedelta(days=1))
    for page in ("/", "/actualites/", "/actualites/flux.xml"):
        assert "Secret" not in client.get(page).content.decode()
    assert client.get("/actualites/secret-brouillon/").status_code == client.get("/actualites/secret-futur/").status_code == 404


def test_apercu_reserve_a_l_administration(chef):
    Article.objects.create(titre="Secret brouillon", resume="r")
    assert "Aperçu" in chef.get("/actualites/secret-brouillon/").content.decode()


def test_texte_nettoye():
    html = rendre("## Titre\n\n<script>alert(1)</script><img src=x onerror=alert(1)> [x](javascript:alert(1)) **gras**")
    assert "<h2>Titre</h2>" in html and "<strong>gras</strong>" in html
    assert not any(m in html for m in ("<script", "onerror", "javascript:", "<img"))


def test_adresses_uniques():
    assert [Article.objects.create(titre="Même titre", resume="r").slug for _ in range(3)] == \
        ["meme-titre", "meme-titre-2", "meme-titre-3"]


def formulaire(**plus):
    return {"titre": "Alerte du jour", "categorie": "alerte", "resume": "Résumé", "texte": "Texte", "publie": "on",
            "date_0": "26/12/2026", "date_1": "08:00:00", "source_nom": "", "source_url": "", "image_alt": "", "slug": "", **plus}


def test_publier_avec_image(chef):
    from PIL import Image as Pillow
    photo = Pillow.new("RGB", (2400, 1200), "navy")
    exif = photo.getexif()
    exif[0x010E] = "position secrete"
    tampon = io.BytesIO()
    photo.save(tampon, "JPEG", exif=exif)
    reponse = chef.post("/gestion/contenu/article/add/", formulaire(
        nouvelle_image=SimpleUploadedFile("p.jpg", tampon.getvalue()), image_alt="Un écran"))
    assert reponse.status_code == 302, reponse.context["errors"]
    article = Article.objects.get(titre="Alerte du jour")
    image = Client().get(article.image.get_absolute_url())
    assert image.headers["Content-Type"] == "image/webp" and (article.image.largeur, article.image.hauteur) == (1600, 800)
    assert b"position secrete" not in image.content
    assert "Un écran" in Client().get(article.get_absolute_url()).content.decode()


@pytest.mark.parametrize("contenu", [b"<svg onload=alert(1)>", b"GIF89a", b""])
def test_faux_fichier_image_refuse(chef, contenu):
    reponse = chef.post("/gestion/contenu/article/add/", formulaire(
        nouvelle_image=SimpleUploadedFile("p.png", contenu), image_alt="x"))
    assert reponse.status_code == 200 and Image.objects.count() == 10     # seulement les images de depart


# ---------------------------------------------------------------- veille

def test_veille_ne_publie_rien(chef, monkeypatch):
    aujourd_hui = timezone.now()
    rss = f"""<rss><channel><item><title>Faille dans X</title><link>https://cert.cyber.gouv.fr/alerte/CERTFR-1/</link>
      <description>texte protege</description><pubDate>{aujourd_hui:%a, %d %b %Y %H:%M:%S} +0000</pubDate></item></channel></rss>"""
    kev = {"vulnerabilities": [{"cveID": "CVE-2026-1", "vendorProject": "V", "product": "P", "dateAdded": f"{aujourd_hui:%Y-%m-%d}"},
                               {"cveID": "CVE-2001-1", "vendorProject": "V", "product": "P", "dateAdded": "2001-01-01"}]}
    monkeypatch.setattr(veille, "telecharger", lambda url: rss.encode() if "cert" in url else json.dumps(kev).encode())
    avant = Article.objects.count()
    assert chef.get("/gestion/contenu/article/veille/").status_code == 405
    for _ in range(2):      # la deuxieme fois n'ajoute rien
        assert chef.post("/gestion/contenu/article/veille/").status_code == 302
        assert Article.objects.count() == avant + 2
    nouveaux = Article.objects.exclude(source_url="").exclude(source_nom="Rapid7")      # article de depart
    assert not nouveaux.filter(publie=True).exists() and not nouveaux.filter(texte__contains="protege").exists()


def test_veille_source_en_panne(monkeypatch):
    def panne(url):
        raise OSError("coupure")
    monkeypatch.setattr(veille, "telecharger", panne)
    ajoutes, erreurs = veille.importer()
    assert ajoutes == 0 and len(erreurs) == 2


def test_veille_xml_piege():
    bombe = b'<!DOCTYPE x [<!ENTITY a "aaaa">]><rss><item><title>&a;</title></item></rss>'
    with pytest.raises(Exception):
        list(veille.lire_cert_fr(bombe))


def test_vrai_format_du_cert_fr():
    """Extrait du flux reel, lu le 27 decembre 2026 (descriptions retirees). Le flux va du plus ancien au plus recent."""
    elements = list(veille.lire_cert_fr((RACINE / "tests" / "donnees" / "cert-fr-alerte.xml").read_bytes()))
    assert [e[0] for e in elements] == ["Vulnérabilité dans Apple Mac OS X", "Vulnérabilité dans OpenSSH",
                                        "Multiples vulnérabilités dans les produits Papercut"]
    assert elements[-1][1].endswith("/CERTFR-2026-ALE-025/") and elements[-1][2].date().isoformat() == "2026-12-24"


# --------------------------------------------------------------- console

def test_alerte_wazuh(chef):
    s, jeton = source()
    assert envoyer(jeton, WAZUH).status_code == 201
    assert envoyer(jeton, WAZUH).status_code == 200 and Alerte.objects.count() == 1      # doublon
    a = Alerte.objects.get()
    assert (a.titre, a.gravite, a.machine, a.mitre, a.regle) == ("sshd: brute force", 3, "srv-paie", "T1110", "5763")
    brut = json.dumps(a.details)
    assert "4111111111111111" not in brut and "cvv=123" not in brut
    assert "sshd: brute force" in chef.get("/soc/alertes/").content.decode()
    assert chef.get("/soc/alertes/dernier").json() == {"dernier": a.pk}
    assert chef.post(a.get_absolute_url(), {"statut": "resolue", "note": "IP bloquée"}).status_code == 302
    a.refresh_from_db()
    assert (a.statut, a.note, a.traitee_par.username) == ("resolue", "IP bloquée", "chef")
    assert "IP bloquée" in chef.get(a.get_absolute_url()).content.decode()


def test_alerte_splunk():
    _, jeton = source("splunk")
    adresse = f"/api/alertes/{jeton}/"
    assert Client(enforce_csrf_checks=True).post(adresse, json.dumps(SPLUNK), content_type="application/json").status_code == 201
    a = Alerte.objects.get()
    assert (a.titre, a.gravite, a.machine) == ("Échecs SSH", 4, "web-1")
    # recherche sans nom, comme dans l'exemple de la documentation de Splunk
    sans_nom = {**SPLUNK, "sid": "autre", "search_name": None, "result": {"sourcetype": "mongod", "count": "8"}}
    assert envoyer(jeton, sans_nom).status_code == 201


def test_jeton_dans_adresse_reserve_a_splunk():
    _, jeton = source()
    assert Client().post(f"/api/alertes/{jeton}/", json.dumps(WAZUH), content_type="application/json").status_code == 401


def test_acces_refuses():
    s, jeton = source()
    assert envoyer("faux", WAZUH).status_code == 401
    assert Client().post("/api/alertes/", "{}", content_type="application/json").status_code == 401
    assert Client().get("/api/alertes/").status_code == 405
    s.active = False
    s.save()
    assert envoyer(jeton, WAZUH).status_code == 401 and not Alerte.objects.exists()
    for _ in range(20):
        code = envoyer("faux", WAZUH).status_code
    assert code == 429


@pytest.mark.parametrize("corps", ["", "[]", "{}", "null", "pas du json", '{"rule": "x"}', '{"rule":{"level":3}}', "[" * 50000])
def test_corps_invalides(corps):
    _, jeton = source()
    r = Client().post("/api/alertes/", corps, content_type="application/json", headers={"Authorization": f"Bearer {jeton}"})
    assert r.status_code == 400 and not Alerte.objects.exists()


def test_limites_de_reception():
    _, jeton = source()
    assert envoyer(jeton, {**WAZUH, "x": "a" * 300_000}).status_code == 413
    soc.par_source.passages.clear()
    codes = [envoyer(jeton, {**WAZUH, "id": str(i)}).status_code for i in range(121)]
    assert codes == [201] * 120 + [429]


def test_console_privee(client):
    s, jeton = source()
    envoyer(jeton, WAZUH)
    for page in ("/soc/alertes/", "/soc/alertes/dernier", Alerte.objects.get().get_absolute_url()):
        assert client.get(page).status_code == 404
    User.objects.create_user("simple", "", MDP)      # un compte sans droit d'administration ne suffit pas
    client.login(username="simple", password=MDP)
    assert client.get("/soc/alertes/").status_code == 404
    for page in ("/", "/soc/"):
        assert "sshd" not in client.get(page).content.decode()


def test_adresse_secrete_de_l_administration():
    """Avec ADMIN_CHEMIN, l'ancienne adresse disparait et aucune page publique ne montre la nouvelle."""
    code = """
import django; django.setup()
from django.test import Client
from django.test.utils import setup_test_environment; setup_test_environment()
from django.core.management import call_command; call_command('migrate', verbosity=0)
c = Client()
for p in ('/', '/soc/', '/soc/alertes/', '/audit/', '/actualites/', '/projets/', '/cartes', '/health', '/gestion/', '/admin/', '/rien/'):
    r = c.get(p); t = r.content.decode() + str(dict(r.headers))
    assert 'espace-essai' not in t and '/gestion' not in t.replace('Not Found', ''), p
    assert (r.status_code == 404) == (p in ('/soc/alertes/', '/gestion/', '/admin/', '/rien/')), (p, r.status_code)
r = c.get('/espace-essai-42/login/'); assert r.status_code == 200 and 'noindex' in r.headers['X-Robots-Tag']
print('bon')
"""
    env = {**os.environ, "DJANGO_SETTINGS_MODULE": "cybershield.web.settings", "PYTHONPATH": str(RACINE), "CYBERSHIELD_SQLITE": ":memory:"}
    env.pop("DATABASE_URL", None)
    fait = subprocess.run([sys.executable, "-c", code], env={**env, "ADMIN_CHEMIN": "/espace-essai-42/"}, capture_output=True, text=True)
    assert fait.stdout.strip() == "bon", fait.stderr
    mauvais = subprocess.run([sys.executable, "-c", code], env={**env, "ADMIN_CHEMIN": "actualites"}, capture_output=True, text=True)
    assert "ADMIN_CHEMIN" in mauvais.stderr and mauvais.returncode


def test_contenu_hostile_affiche_sans_danger(chef):
    _, jeton = source()
    envoyer(jeton, {**WAZUH, "rule": {**WAZUH["rule"], "description": "<script>alert(1)</script>"}})
    for page in ("/soc/alertes/", Alerte.objects.get().get_absolute_url()):
        assert "<script>alert(1)" not in chef.get(page).content.decode()


def test_jeton_montre_une_seule_fois(chef):
    page = chef.post("/gestion/soc/source/add/", {"nom": "Mon Wazuh", "type": "wazuh", "active": "on"}, follow=True).content.decode()
    jeton = re.search(r"Jeton : <code>([\w-]{43})</code>", page)[1]
    s = Source.objects.get()
    assert s.empreinte == Source.calcule(jeton) and jeton not in str(vars(s))
    assert jeton not in chef.get(f"/gestion/soc/source/{s.pk}/change/").content.decode()
    assert envoyer(jeton, WAZUH).status_code == 201


def test_nettoyage(settings):
    s, _ = source()
    settings.ALERTES_MAX = 5
    for i in range(9):
        Alerte.objects.create(source=s, reference=str(i), titre="t", gravite=1,
                              recue=timezone.now() - timedelta(days=99 if i == 8 else 0))
    Alerte.nettoyer()
    assert sorted(Alerte.objects.values_list("reference", flat=True)) == ["3", "4", "5", "6", "7"]


def test_gravites():
    assert [formats.gravite_wazuh(n) for n in (3, 4, 7, 8, 11, 12, 15, None)] == [1, 2, 2, 3, 3, 4, 4, 2]


# ------------------------------------------------------------- connexion

def test_mots_de_passe_repetes_bloques(client):
    User.objects.create_superuser("chef", "", MDP)
    essai = {"username": "chef", "password": "faux"}
    assert [client.post("/gestion/login/", essai).status_code for _ in range(9)] == [200] * 8 + [429]
    assert client.post("/gestion/login/", {"username": "chef", "password": MDP}).status_code == 429


def test_premier_administrateur(monkeypatch, capsys):
    monkeypatch.setenv("ADMIN_UTILISATEUR", "chef")
    monkeypatch.setenv("ADMIN_MOT_DE_PASSE", "123")
    call_command("creer_admin")
    assert not User.objects.exists() and "refusé" in capsys.readouterr().err
    monkeypatch.setenv("ADMIN_MOT_DE_PASSE", MDP)
    call_command("creer_admin")
    monkeypatch.setenv("ADMIN_MOT_DE_PASSE", "Autre-long-secret-9")
    call_command("creer_admin")                      # ne change jamais un compte existant
    assert User.objects.get().check_password(MDP) and MDP not in capsys.readouterr().out


# ------------------------------------------------ double authentification

DOUBLE = "/gestion/double-authentification/"


def code_de(appareil, decalage=0):
    return f"{totp(appareil.bin_key, drift=decalage):06d}"


def test_double_auth_du_debut_a_la_fin(client):
    User.objects.create_superuser("chef", "", MDP)
    _, jeton = source()
    envoyer(jeton, WAZUH)
    client.login(username="chef", password=MDP)
    Article.objects.create(titre="Secret brouillon", resume="r")
    alerte = Alerte.objects.get().get_absolute_url()
    for page in ("/gestion/", "/gestion/contenu/article/", "/soc/alertes/", "/soc/alertes/dernier", alerte, "/actualites/secret-brouillon/"):
        reponse = client.get(page)
        assert reponse.status_code == 302 and reponse.headers["Location"] == DOUBLE, page
    assert client.post(alerte, {"statut": "resolue"}).headers["Location"] == DOUBLE
    assert Alerte.objects.get().statut == "nouvelle"
    client.get("/soc/alertes/")
    page = client.get(DOUBLE)
    appareil = TOTPDevice.objects.get()
    assert "<svg" in page.content.decode() and not appareil.confirmed and "no-store" in page.headers["Cache-Control"]
    assert "refusé" in client.post(DOUBLE, {"code": "000000" if code_de(appareil) != "000000" else "111111"}).content.decode()
    TOTPDevice.objects.update(throttling_failure_count=0, throttling_failure_timestamp=None)
    utilise = code_de(appareil)
    fini = client.post(DOUBLE, {"code": utilise}).content.decode()
    secours = list(StaticToken.objects.values_list("token", flat=True))
    assert len(secours) == 10 and all(c in fini for c in secours) and 'href="/soc/alertes/"' in fini
    assert client.get("/soc/alertes/").status_code == client.get("/gestion/").status_code == 200
    gestion = client.get(DOUBLE).content.decode()
    assert "<svg xmlns" not in gestion and not any(c in gestion for c in secours)

    # nouvelle connexion : le mot de passe seul ne suffit pas, et la cle n'est plus montree
    autre = Client()
    autre.login(username="chef", password=MDP)
    assert autre.get("/gestion/").status_code == 302
    page = autre.get(DOUBLE).content.decode()
    assert "Entrez votre code" in page and "Code QR" not in page
    assert "refusé" in autre.post(DOUBLE, {"code": utilise}).content.decode()       # code deja utilise
    TOTPDevice.objects.update(throttling_failure_count=0, throttling_failure_timestamp=None)
    assert autre.post(DOUBLE, {"code": code_de(appareil, 1)}).status_code == 302
    assert autre.get("/gestion/").status_code == 200

    # code de secours : une seule fois
    assert [_connexion_secours(secours[0]) for _ in range(2)] == [302, 200]


def _connexion_secours(code):
    c = Client()
    c.login(username="chef", password=MDP)
    return c.post(DOUBLE, {"code": code}).status_code


def test_double_auth_essais_ralentis(client):
    chef = User.objects.create_superuser("chef", "", MDP)
    appareil = TOTPDevice.objects.create(user=chef, name="t", confirmed=True)
    client.login(username="chef", password=MDP)
    bon = code_de(appareil)
    for i in range(5):
        client.post(DOUBLE, {"code": f"{(int(bon) + 1 + i) % 10**6:06d}"})
    assert client.post(DOUBLE, {"code": bon}).status_code == 200      # meme le bon code doit attendre
    assert client.get("/gestion/").status_code == 302


def test_double_auth_action_sans_code(chef):
    assert "refusé" in chef.post(DOUBLE, {"action": "telephone", "code": ""}).content.decode()
    assert TOTPDevice.objects.filter(confirmed=True).count() == 1
    assert chef.post(DOUBLE, {"action": "telephone", "code": code_de(TOTPDevice.objects.get())}).status_code == 302
    assert not TOTPDevice.objects.exists() and chef.get("/soc/alertes/").status_code == 302


def test_cles_absentes_de_l_administration(chef):
    assert "otp_totp" not in chef.get("/gestion/").content.decode()
    assert chef.get("/gestion/otp_totp/totpdevice/").status_code == 404


def test_double_auth_remise_a_zero(monkeypatch):
    chef = User.objects.create_superuser("chef", "", MDP)
    TOTPDevice.objects.create(user=chef, name="t", confirmed=True)
    monkeypatch.setenv("ADMIN_REINITIALISER_2FA", "chef:2026-01-01")
    call_command("creer_admin")
    assert TOTPDevice.objects.exists()                                # date passee : sans effet
    monkeypatch.setenv("ADMIN_REINITIALISER_2FA", f"chef:{timezone.localdate()}")
    call_command("creer_admin")
    assert not TOTPDevice.objects.exists()


# ----------------------------------------------------- script pour Wazuh

@pytest.mark.skipif(sys.platform == "win32", reason="serveur Wazuh : Linux")
def test_script_wazuh(tmp_path):
    recus = []

    class Console(BaseHTTPRequestHandler):
        def do_POST(self):
            recus.append((self.headers["Authorization"], json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
            self.send_response(201)
            self.end_headers()

        def log_message(self, *a):
            pass

    serveur = HTTPServer(("127.0.0.1", 0), Console)
    threading.Thread(target=serveur.serve_forever, daemon=True).start()
    (tmp_path / "a.json").write_text(json.dumps(WAZUH), encoding="utf-8")
    config, journal = tmp_path / "c.json", tmp_path / "j.log"

    def lancer(adresse):
        config.write_text(json.dumps({"adresse": adresse, "jeton": "JETON-SECRET"}), encoding="utf-8")
        return subprocess.run([sys.executable, str(RACINE / "integrations/wazuh/custom-cybershield.py"), str(tmp_path / "a.json")],
                              env={**os.environ, "CYBERSHIELD_CONFIG": str(config), "CYBERSHIELD_JOURNAL": str(journal),
                                   "NO_PROXY": "127.0.0.1"}, capture_output=True, text=True).returncode
    try:
        assert lancer(f"http://127.0.0.1:{serveur.server_port}/api/alertes/") == 0
        assert lancer("http://exemple.com/") == 2
    finally:
        serveur.shutdown()
    entete, corps = recus[0]
    assert len(recus) == 1 and entete == "Bearer JETON-SECRET"
    assert "full_log" not in corps and formats.lire("wazuh", corps)["titre"] == "sshd: brute force"
    assert "JETON-SECRET" not in journal.read_text(encoding="utf-8")


@pytest.mark.skipif(sys.platform != "linux", reason="serveur Wazuh : Linux")
def test_installation_wazuh(tmp_path):
    for d in ("etc", "integrations"):
        (tmp_path / d).mkdir()
    conf = tmp_path / "etc/ossec.conf"
    conf.write_text("<ossec_config>\n</ossec_config>\n", encoding="utf-8")
    origine, jeton = conf.read_text(), "A" * 43

    def lancer(*args, saisie=jeton):
        return subprocess.run(["bash", str(RACINE / "integrations/wazuh/relier_console.sh"), *args], input=saisie + "\n", text=True,
                              capture_output=True, env={**os.environ, "OSSEC": str(tmp_path), "SANS_REDEMARRAGE": "1"})
    for _ in range(2):
        fait = lancer()
        assert fait.returncode == 0 and jeton not in fait.stdout + fait.stderr, fait.stderr
    assert conf.read_text().count("custom-cybershield.py") == 1 and jeton not in conf.read_text()
    reglages = tmp_path / "etc/cybershield.json"
    assert json.loads(reglages.read_text())["jeton"] == jeton and oct(reglages.stat().st_mode)[-3:] == "640"
    assert lancer(saisie="mauvais").returncode == 1 and conf.read_text().count("custom-cybershield.py") == 1
    assert lancer("--retirer").returncode == 0 and conf.read_text() == origine and not reglages.exists()


@pytest.mark.skipif(sys.platform != "linux", reason="serveur Wazuh : Linux")
def test_essai_reel_wazuh_logique(tmp_path):
    """Wazuh est simule ici : on verifie seulement que le script reconnait la reussite et l'echec."""
    for d in ("etc", "logs/alerts"):
        (tmp_path / d).mkdir(parents=True)
    ev, suivi, alertes = tmp_path / "ev.json", tmp_path / "logs/integrations.log", tmp_path / "logs/alerts/alerts.json"
    (tmp_path / "etc/ossec.conf").write_text(f"custom-cybershield.py {ev}")
    (tmp_path / "etc/cybershield.json").write_text("{}")
    env = {**os.environ, "OSSEC": str(tmp_path), "EVENEMENTS": str(ev), "SANS_SERVICE": "1", "PAS": "0.2", "ATTENTE": "12",
           "PATH": f"{Path(sys.executable).parent}:{os.environ['PATH']}"}
    script = ["bash", str(RACINE / "integrations/wazuh/essai_reel.sh")]
    faux = f"""while [ ! -s {ev} ]; do sleep .1; done; sleep 1; echo '{{"rule":{{"id":"100101"}}}}' >> {alertes}; echo "x cybershield: alerte 1 %s" >> {suivi}"""
    for fin, code, texte in (("envoyee", 0, "Essai réel réussi"), ("non envoyee : reponse 401", 1, "reponse 401")):
        ev.unlink(missing_ok=True)
        wazuh = subprocess.Popen(["bash", "-c", faux % fin])
        fait = subprocess.run(script, env=env, capture_output=True, text=True)
        wazuh.wait()
        assert fait.returncode == code and texte in fait.stdout, fait.stdout + fait.stderr
