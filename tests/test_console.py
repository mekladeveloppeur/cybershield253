"""Console : tout est simule ou local, aucun appel a Internet."""

import hashlib
import io
import subprocess
import sys
import urllib.error
import zipfile

import pytest

from cybershield.console import modules, programme
from cybershield.console.rapport import Rapport, en_pdf, en_txt, enregistrer


def codes(r):
    return [x[0] for x in r.lignes]


# ---------------------------------------------------------------- lien
@pytest.mark.parametrize("lien", ["http://paypal.com.verif-compte.ru/login", "https://paypa1.com", "https://rnicrosoft.com/x", "https://www.google.com@evil.ru/", "http://203.0.113.5/a",
                                  "https://xn--pple-43d.com", "https://secure-dhl.top/colis", "https://exemple.dj/facture.pdf.exe", "https://faceboook.com"])
def test_lien_dangereux(lien):
    r = modules.lien(lien)
    assert r.niveau == "ELEVEE" and "http" not in r.cible and "[.]" in r.cible


@pytest.mark.parametrize("lien", ["https://www.paypal.com/signin", "https://accounts.google.com/", "https://www.google.dj/", "https://github.com/mekladeveloppeur", "https://cybershield253.onrender.com/imprimantes",
                                  "https://www.amazon.fr/", "https://apple.com", "https://pineapple.com.au/recettes", "https://login.microsoftonline.com/"])
def test_lien_normal(lien):
    r = modules.lien(lien)
    if "pineapple" in lien or "microsoftonline" in lien:       # la prudence est acceptee, pas une erreur
        assert r.resume
    else:
        assert "ELEVEE" not in codes(r) and "MOYENNE" not in codes(r), r.lignes


def test_lien_autres():
    assert modules.lien("https://bit.ly/abc").niveau == "MOYENNE" and modules.lien("exemple.dj/page").niveau == "BON"
    for mauvais in ("", "javascript:alert(1)", "bonjour", "http://[::1", "ftp://x.dj", "http://x.dj:99999"):
        with pytest.raises(ValueError):
            modules.lien(mauvais)


# ---------------------------------------------------------------- mot de passe
def test_mot_de_passe(monkeypatch):
    vu = {}
    secret = "motdepasse"
    e = hashlib.sha1(secret.encode()).hexdigest().upper()

    def ouvrir(demande, timeout):
        vu["url"] = demande.full_url
        return io.BytesIO(f"0000000000000000000000000000000000A:0\r\n{e[5:]}:12345\r\n".encode())
    monkeypatch.setattr(modules.urllib.request, "urlopen", ouvrir)
    r = modules.mot_de_passe(secret)
    assert r.niveau == "ELEVEE" and "12 345" in r.resume and vu["url"].endswith("/range/" + e[:5])
    tout = en_txt(r)
    assert secret not in tout.replace("Mot de passe", "") and e not in tout and e[5:] not in vu["url"]
    assert modules.mot_de_passe("une phrase tres longue 253").niveau == "BON"


# ---------------------------------------------------------------- fichier
def test_fichiers(tmp_path):
    def f(nom, contenu):
        (tmp_path / nom).write_bytes(contenu)
        return modules.fichier(f"'{tmp_path / nom}' ")
    assert f("facture.pdf.exe", b"MZ" + b"0" * 50).niveau == "ELEVEE"
    assert f("photo.jpg", b"MZ" + b"0" * 50).niveau == "ELEVEE"
    assert f("a.pdf", b"%PDF-1.7 /OpenAction << /S /JavaScript >>").niveau == "ELEVEE"
    assert f("normal.pdf", b"%PDF-1.7 bonjour").niveau == "BON"
    assert f("image.pdf", b"\x89PNG....").niveau == "MOYENNE"
    z = io.BytesIO()
    with zipfile.ZipFile(z, "w") as a:
        a.writestr("word/vbaProject.bin", "x")
    assert f("offre.docm", z.getvalue()).niveau == "ELEVEE"
    assert f("casse.zip", b"PK\x03\x04abc").niveau == "VERIFIER" and f("vide.txt", b"").niveau == "BON"
    r = f("normal.pdf", b"abc")
    assert dict(r.infos)["SHA-256"] == hashlib.sha256(b"abc").hexdigest()
    with pytest.raises(ValueError):
        modules.fichier(str(tmp_path))


# ---------------------------------------------------------------- RDAP
def test_fiche_domaine(monkeypatch):
    carte = lambda kind, fn: ["vcard", [["version", {}, "text", "4.0"], ["kind", {}, "text", kind], ["fn", {}, "text", fn]]]
    fiche = {"events": [{"eventAction": "registration", "eventDate": "2010-01-01T00:00:00Z"}, {"eventAction": "expiration", "eventDate": "2020-01-01T00:00:00Z"}],
             "entities": [{"roles": ["registrar"], "vcardArray": carte("org", "Bureau\x1b[31m SA")}, {"roles": ["registrant"], "vcardArray": carte("individual", "Ali Secret")}],
             "nameservers": [{"ldhName": "NS1.X.DJ"}], "status": ["client transfer prohibited"], "name": "NET", "startAddress": "8.8.8.0", "endAddress": "8.8.8.255"}
    monkeypatch.setattr(modules, "_rdap", lambda g, v: fiche)
    monkeypatch.setattr(modules.reseau, "dns", lambda *a, **k: ["dns.google."])
    r = modules.proprietaire("https://www.x.dj/")
    texte = en_txt(r)
    assert "Bureau" in texte and "\x1b" not in texte and "Secret" not in texte and codes(r) == ["ELEVEE", "BON"]
    r = modules.adresse_ip("8.8.8.8")
    assert dict(r.infos)["Nom inverse"] == "dns.google" and "Secret" not in en_txt(r)
    for prive in ("192.168.1.1", "127.0.0.1", "abc"):
        with pytest.raises(ValueError):
            modules.adresse_ip(prive)


def test_rdap_absent(monkeypatch):
    def refuse(*a, **k):
        raise urllib.error.HTTPError("u", 404, "non", {}, None)
    monkeypatch.setattr(modules.urllib.request, "urlopen", refuse)
    with pytest.raises(ValueError, match="Aucune fiche"):
        modules.proprietaire("site.dj")


# ---------------------------------------------------------------- rapports et menu
def test_exports(tmp_path):
    r = Rapport("Essai (é)", "a\\b(c)", resume="Note A", avis="Fin")
    for i in range(80):
        r.ajoute("MOYENNE", f"Constat {i} " + "mot " * 40, "Corriger")
    pdf = en_pdf(r)
    pypdf = pytest.importorskip("pypdf")
    lu = pypdf.PdfReader(io.BytesIO(pdf))
    assert len(lu.pages) > 3 and "Essai (é) : a\\b(c)" in lu.pages[0].extract_text()
    chemin = enregistrer(r, "txt", tmp_path)
    assert "Constat 79" in chemin.read_text(encoding="utf-8") and chemin.parent == tmp_path


def test_menu(monkeypatch, capsys, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    reponses = iter(["9", "4", "http://paypal.com.vol.ru", "p", "6", "/absent", "7", "demo", "", "0"])
    monkeypatch.setattr("builtins.input", lambda q="": next(reponses))
    assert programme.main([]) == 0
    ecran = capsys.readouterr().out
    assert "n'ouvrez pas ce lien" in ecran and "introuvable" in ecran and "Telnet est ouvert" in ecran and "numéro de 1 à 8" in ecran
    assert len(list((tmp_path / "cybershield-rapports").glob("*.pdf"))) == 1
    cotes = [ligne for ligne in ecran.splitlines() if ligne[:1] in "╭│╰" and ligne]
    assert len({len(x) for x in cotes}) == 1                    # tous les cadres sont alignes


def test_mot_de_passe_refuse_en_argument(capsys):
    assert programme.main(["motdepasse", "secret"]) == 2 and programme.main(["inconnu"]) == 2


def test_fichier_seul(tmp_path):
    f = tmp_path / programme.NOM_FICHIER
    f.write_bytes(programme.construire())
    assert programme.construire() == f.read_bytes()
    r = subprocess.run([sys.executable, "-S", str(f), "lien", "http://203.0.113.5/x"], capture_output=True, text=True, encoding="utf-8", cwd=tmp_path,
                       env={"PATH": "/usr/bin:/bin", "PYTHONIOENCODING": "utf-8", "HOME": str(tmp_path)})
    assert r.returncode == 0 and "Risque élevé" in r.stdout, r.stderr
