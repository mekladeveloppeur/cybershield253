"""Module Domaine : le DNS est simule, le web tourne sur 127.0.0.1."""

import io
import json
import socket
import ssl
import threading
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from cybershield.domaine import controle, programme, reseau
from cybershield.domaine.controle import Resultat, controler, controler_mail, controler_web, nettoyer

ZONE = {}


@pytest.fixture
def zone(monkeypatch):
    ZONE.clear()
    monkeypatch.setattr(reseau, "dns", lambda nom, genre, timeout=5: ZONE.get((nom, genre), []))
    monkeypatch.setattr(reseau, "sous_domaines", lambda d, timeout=12: ["www." + d, "admin." + d, "vpn2." + d, "testament." + d])
    return ZONE


def mail(zone, spf=(), dmarc=(), mx=("10 mx.site.dj.",), domaine="site.dj"):
    zone[domaine, "TXT"], zone[domaine, "MX"], zone["_dmarc." + domaine, "TXT"] = list(spf), list(mx), list(dmarc)
    r = Resultat(domaine, "")
    controler_mail(r)
    return r, {c.code for c in r.constats}


@pytest.mark.parametrize("saisie, attendu", [("https://WWW.Mon-Site.dj/page?x=1", "mon-site.dj"), ("ali@site.dj", "site.dj"), ("site.dj:443", "site.dj"),
                                              ("café.fr", "xn--caf-dma.fr"), ("a.b.gouv.dj.", "a.b.gouv.dj")])
def test_saisie_acceptee(saisie, attendu):
    assert nettoyer(saisie) == attendu


@pytest.mark.parametrize("saisie", ["", "site", "127.0.0.1", "[::1]", "169.254.169.254", "-x.dj", "a..dj", "site.dj\r\nX: 1", "x.local", "a" * 64 + ".dj", "<b>.dj", "x.internal"])
def test_saisie_refusee(saisie):
    with pytest.raises(ValueError):
        nettoyer(saisie)


def test_mail_sans_protection(zone):
    r, codes = mail(zone)
    assert codes == {"spf-absent", "dmarc-absent"} and r.mail and any("DKIM" in a for a in r.a_verifier)


def test_mail_bien_protege(zone):
    zone["google._domainkey.site.dj", "TXT"] = ["v=DKIM1; k=rsa; p=MIIBIjANBg"]
    r, codes = mail(zone, ["google-site=1", "v=spf1 ip4:192.0.2.1 -all"], ["v=DMARC1; p=reject; rua=mailto:a@site.dj"])
    assert codes == set() and len(r.bons) == 3 and not r.a_verifier


@pytest.mark.parametrize("spf, code", [("v=spf1 +all", "spf-ouvert"), ("v=spf1 all", "spf-ouvert"), ("v=spf1 mx ?all", "spf-neutre"), ("v=spf1 mx", "spf-neutre"),
                                       ("v=spf1 " + " ".join(f"exists:e{i}.dj" for i in range(11)) + " -all", "spf-long")])
def test_spf(zone, spf, code):
    assert code in mail(zone, [spf], ["v=DMARC1; p=reject; rua=mailto:a@b.dj"])[1]


def test_spf_double_boucle_et_redirection(zone):
    assert "spf-double" in mail(zone, ["v=spf1 -all", "v=spf1 mx -all"])[1]
    zone["boucle.dj", "TXT"] = ["v=spf1 include:site.dj include:boucle.dj ~all"]
    assert not {c for c in mail(zone, ["v=spf1 include:boucle.dj ~all"])[1] if c.startswith("spf")}
    assert not {c for c in mail(zone, ["v=spf1 redirect=boucle.dj"])[1] if c.startswith("spf")}


@pytest.mark.parametrize("dmarc, attendu", [("v=DMARC1; p=none", {"dmarc-observe", "dmarc-muet"}), ("v=DMARC1;p=quarantine;pct=50;rua=mailto:x@y.dj", {"dmarc-partiel"}),
                                            ("V=DMARC1; P=Reject; rua=mailto:x@y.dj", set())])
def test_dmarc(zone, dmarc, attendu):
    assert mail(zone, ["v=spf1 -all"], [dmarc])[1] == attendu


def test_dmarc_du_parent(zone):
    zone["_dmarc.site.dj", "TXT"] = ["v=DMARC1; p=none; sp=reject; rua=mailto:x@site.dj"]
    zone["www2.site.dj", "TXT"] = ["v=spf1 -all"]
    r = Resultat("www2.site.dj", "")
    controler_mail(r)
    assert not r.constats


# ---------------------------------------------------------------- site web local
@pytest.fixture(scope="module")
def certificat(tmp_path_factory):
    import subprocess
    d = tmp_path_factory.mktemp("cert")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "60", "-keyout", d / "k.pem", "-out", d / "c.pem",
                    "-subj", "/CN=site.dj", "-addext", "subjectAltName=DNS:site.dj"], check=True, capture_output=True)
    return d


class Page(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(self.server.code)
        for k, v in self.server.entetes.items():
            self.send_header(k, v)
        self.end_headers()

    def log_message(self, *a):
        pass


@pytest.fixture
def web(monkeypatch, zone, certificat):
    """Dirige 192.0.2.10:80 et :443 vers des serveurs locaux."""
    ouverts, ports = [], {}

    def lancer(port, code=200, entetes=None, tls=False):
        s = ThreadingHTTPServer(("127.0.0.1", 0), Page)
        s.code, s.entetes = code, entetes or {}
        if tls:
            c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            c.load_cert_chain(certificat / "c.pem", certificat / "k.pem")
            s.socket = c.wrap_socket(s.socket, server_side=True)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        ouverts.append(s)
        ports[port] = s.server_address[1]

    def prise(ip, port, timeout):
        assert ip == "192.0.2.10"
        if ports.get(port) == "muet":
            raise TimeoutError
        if port not in ports:
            raise ConnectionRefusedError
        return socket.create_connection(("127.0.0.1", ports[port]), timeout=timeout)
    monkeypatch.setattr(reseau, "_socket", prise)
    monkeypatch.setattr(reseau, "adresses", lambda nom: ["192.0.2.10"])
    lancer.ports = ports
    confiance = ssl.create_default_context(cafile=certificat / "c.pem")
    lancer.controle = lambda ctx=confiance: _web(ctx)
    yield lancer
    for s in ouverts:
        s.shutdown()
        s.server_close()


def _web(ctx):
    r = Resultat("site.dj", "")
    controler_web(r, ctx)
    return r, {c.code for c in r.constats}


def test_web_bien_regle(web):
    web(80, 301, {"Location": "https://site.dj/"})
    web(443, 200, {"Strict-Transport-Security": "max-age=31536000"}, tls=True)
    r, codes = web.controle()
    assert codes == set() and r.web and len(r.bons) == 3


def test_web_defauts(web):
    web(80)
    web(443, tls=True)
    assert web.controle()[1] == {"http-ouvert", "hsts-absent"}


def test_web_certificat_non_reconnu(web):
    web(443, tls=True)
    r, codes = web.controle(ssl.create_default_context())
    assert codes == {"certificat"} and "autorité" in r.constats[0].risque


def test_web_sans_https(web):
    web(80)
    assert web.controle()[1] == {"https-absent"}


def test_web_muet_pas_de_note(web):
    web.ports.update({80: "muet", 443: "muet"})
    r, codes = web.controle()
    assert codes == set() and not r.web and r.a_verifier


def test_adresses_privees_refusees(zone):
    zone["site.dj", "A"] = ["10.0.0.5", "127.0.0.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "bidon", "8.8.8.8"]
    zone["site.dj", "AAAA"] = ["::1", "fd00::1", "::ffff:127.0.0.1", "2002:7f00:1::", "64:ff9b::7f00:1", "2606:4700::1111"]
    assert reseau.adresses("site.dj") == ["8.8.8.8", "2606:4700::1111"]


# ---------------------------------------------------------------- ensemble
def test_controle_complet(zone, web):
    web(80, 301, {"Location": "https://site.dj/"})
    web(443, 200, {"Strict-Transport-Security": "max-age=1"}, tls=True)
    ZONE["site.dj", "NS"] = ["ns1.site.dj."]
    r = controler("site.dj", ssl.create_default_context(cafile=None))
    assert r.note == "F" and r.score == 30 and r.sensibles == ["admin.site.dj", "vpn2.site.dj"]
    assert [c.gravite for c in r.constats] == ["ELEVEE"] * 3


def test_pannes_et_domaine_absent(monkeypatch, zone):
    monkeypatch.setattr(reseau, "dns", lambda *a, **k: None)
    with pytest.raises(ValueError, match="n'existe pas"):
        controler("absent.dj")

    def dns(nom, genre, timeout=5):
        if genre == "NS":
            return ["ns."]
        raise reseau.Panne("x")
    monkeypatch.setattr(reseau, "dns", dns)
    r = controler("site.dj")
    assert r.note == "?" and not r.constats and len(r.a_verifier) == 2


def reponse_doh(monkeypatch, *suite):
    suite = list(suite)

    def ouvrir(demande, timeout):
        x = suite.pop(0)
        if isinstance(x, Exception):
            raise x
        return io.BytesIO(x if isinstance(x, bytes) else json.dumps(x).encode())
    monkeypatch.setattr(reseau.urllib.request, "urlopen", ouvrir)


def test_lecture_dns(monkeypatch):
    long = {"Status": 0, "Answer": [{"type": 5, "data": "alias."}, {"type": 16, "data": '"v=spf1 include:a.dj " "-all"'}]}
    google = {"Status": 0, "Answer": [{"type": 16, "data": "v=DMARC1; p=reject"}]}
    reponse_doh(monkeypatch, long, urllib.error.URLError("panne"), google, {"Status": 3}, {"Status": 2}, {"Status": 0}, b"<html>", b"[]")
    assert reseau.dns("a.dj", "TXT") == ["v=spf1 include:a.dj -all"]
    assert reseau.dns("a.dj", "TXT") == ["v=DMARC1; p=reject"]        # Cloudflare en panne, Google repond
    assert reseau.dns("a.dj", "TXT") is None and reseau.dns("a.dj", "TXT") == []
    with pytest.raises(reseau.Panne):
        reseau.dns("a.dj", "TXT")


def test_noms_publics(monkeypatch):
    reponse_doh(monkeypatch, [{"name_value": "*.site.dj\nVPN.site.dj"}, {"name_value": "autre.dj"}, {"name_value": "<x>.site.dj"}, {"name_value": "mail.site.dj"}])
    assert reseau.sous_domaines("site.dj") == ["mail.site.dj", "vpn.site.dj"]


def test_programme_seul(tmp_path):
    import subprocess
    import sys
    f = tmp_path / programme.NOM_FICHIER
    f.write_bytes(programme.construire())
    assert programme.construire() == f.read_bytes()
    r = subprocess.run([sys.executable, "-S", str(f), "127.0.0.1"], capture_output=True, text=True, encoding="utf-8", cwd=tmp_path)
    assert r.returncode == 2 and "nom de domaine" in r.stderr
    assert subprocess.run([sys.executable, "-S", str(f)], capture_output=True, cwd=tmp_path).returncode == 2


# ---------------------------------------------------------------- site
@pytest.mark.django_db
def test_page_domaine(client, monkeypatch):
    from cybershield.web.audit import views
    views._domaines.clear()
    appels = []

    def faux(nom):
        appels.append(nom)
        r = Resultat(nom, "2026-12-29", mail=True, web=True, noms=["admin.site.dj"], sensibles=["admin.<b>.dj"])
        r.ajoute("spf-absent", "E-mails")
        return r
    monkeypatch.setattr(views, "controler", faux)
    assert client.get("/domaine").status_code == 200
    page = client.post("/domaine", {"domaine": "https://www.site.dj/x"}).content.decode()
    assert "80/100" in page and "Aucune règle SPF" in page and "admin.&lt;b&gt;.dj" in page
    client.post("/domaine", {"domaine": "site.dj"})
    assert appels == ["site.dj"]                                  # deuxieme demande : resultat garde
    for mauvais in ("127.0.0.1", "localhost", "<script>", ""):
        reponse = client.post("/domaine", {"domaine": mauvais})
        assert reponse.status_code == 400 and "<script>" not in reponse.content.decode()
    monkeypatch.setattr(views, "domaines_par_heure", views.Limite(0, 60))
    assert client.post("/domaine", {"domaine": "autre.dj"}).status_code == 429


@pytest.mark.django_db
def test_page_domaine_en_panne(client, monkeypatch):
    from cybershield.web.audit import views

    def panne(nom):
        raise reseau.Panne("x")
    monkeypatch.setattr(views, "controler", panne)
    for _ in range(5):                                            # la place est rendue meme apres une erreur
        assert client.post("/domaine", {"domaine": "panne.dj"}).status_code == 503


@pytest.mark.django_db
def test_page_console(client):
    import hashlib
    page = client.get("/console").content.decode()
    fichier = client.get("/console/telecharger")
    assert hashlib.sha256(fichier.content).hexdigest() in page and "cybershield-console.pyz" in fichier["Content-Disposition"]
    accueil = client.get("/").content.decode()
    assert "/domaine" in accueil and "/console" in accueil
    assert client.get("/projets/domaine-et-console/").status_code == 200
    assert "DMARC" in client.get("/actualites/un-escroc-peut-il-ecrire-avec-votre-nom/").content.decode()
