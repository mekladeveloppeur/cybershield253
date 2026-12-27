"""Module Imprimantes : tout se passe sur 127.0.0.1 avec une fausse imprimante."""

import json

import pytest

from cybershield.cli import main
from cybershield.printers import demo, protocols
from cybershield.printers.report import render_html
from cybershield.printers.scanner import Printer, check_host, parse_targets, scan_printers


def scan(names=None, **k):
    with (demo.fake_printer(names) if names else demo.fake_printer()) as ports:
        return check_host("127.0.0.1", ports, 1.0, **k)


def test_mal_configuree():
    demo._Silent.received = b""
    p = scan()
    assert (p.brand, p.model, p.name, p.firmware) == ("Brother", demo.MODEL, "IMP-DEMO", "1.07")
    assert {f.code for f in p.findings} == {"telnet", "snmp-serie", "ftp", "web-clair", "brut", "ipp-clair", "lpd"}
    assert p.grade == "F" and p.score == 5 and [a[2] for a in p.advisories] == ["CVE-2024-51978"]
    assert demo._Silent.received == b""                       # rien envoye sur 9100, LPD, FTP ou Telnet


def test_note_plafonnee_sans_mot_de_passe():
    assert Printer("x").grade == "B" and Printer("x", password_checked=True).grade == "A"
    p = scan(("ipp",), password_checked=True)
    assert p.grade == "A" and [f.code for f in p.findings] == ["ipp-clair"]


def test_pas_une_imprimante():
    assert scan(("web", "ftp")) is None                       # un simple serveur web


def test_partage_sans_reponse_ipp(monkeypatch):
    monkeypatch.setattr(protocols, "ipp_info", lambda *a: {})
    assert scan(("ipp",)) == "127.0.0.1"


@pytest.mark.parametrize("cible, message", [("8.8.8.8", "réseau privé"), ("0.0.0.0/0", "réseau privé"), ("10.0.0.0/8", "trop grand"),
                                            ("exemple.com", "invalide"), ("::1", "réseau privé"), ("172.32.0.1", "réseau privé")])
def test_cibles_refusees(cible, message):
    with pytest.raises(ValueError, match=message):
        parse_targets([cible])


def test_cibles_acceptees():
    assert len(parse_targets(["192.168.1.0/24"])) == 254 and parse_targets(["10.0.0.5", "10.0.0.5"]) == ["10.0.0.5"]
    with pytest.raises(ValueError, match="trop d'adresses"):
        parse_targets(["192.168.1.0/24", "192.168.2.0/24"])


def test_accord_obligatoire(capsys):
    assert main(["imprimantes", "127.0.0.1"]) == 2 and "accord" in capsys.readouterr().err


def test_texte_hostile_echappe():
    with demo.fake_printer(("ipp", "web")) as ports:
        demo._Web.model = "<script>alert(1)</script>\x1b[31m Canon"
        try:
            r = scan_printers(["127.0.0.1"], "essai <b>", ports, 1.0)
        finally:
            demo._Web.model = demo.MODEL
    page = render_html(r)
    assert "<script>alert" not in page and "\x1b" not in page and "essai &lt;b&gt;" in page


def test_reponses_abimees():
    for data in (b"", b"\x01\x01", b"\x01\x01\x00\x00\x00\x00\x00\x01\x04\x41\xff\xff" + b"a" * 5):
        assert protocols._ipp_parse(data) == {}
    with pytest.raises((ValueError, IndexError)):
        protocols._read(b"\x30\x84\xff\xff\xff\xff", 0)


def test_commande_demo(tmp_path, capsys):
    assert main(["imprimantes", "--demo", "-o", str(tmp_path)]) == 0
    assert "Telnet est ouvert" in capsys.readouterr().out
    data = json.loads(next(tmp_path.glob("*.json")).read_text(encoding="utf-8"))
    assert data["imprimantes"][0]["note"] == "F" and len(list(tmp_path.iterdir())) == 3
    assert "DEMO-000253" not in "".join(p.read_text(encoding="utf-8") for p in tmp_path.iterdir())   # numero de serie jamais ecrit


# ---------------------------------------------------------------- programme a telecharger
def lancer(tmp_path, *args, entree=""):
    import os
    import subprocess
    import sys
    from cybershield.printers import programme
    fichier = tmp_path / programme.FILE_NAME
    fichier.write_bytes(programme.build())
    env = {**os.environ, "HOME": str(tmp_path), "USERPROFILE": str(tmp_path), "BROWSER": "true", "PYTHONIOENCODING": "utf-8"}
    env.pop("PYTHONPATH", None)          # -S : sans aucune bibliotheque installee
    return subprocess.run([sys.executable, "-S", str(fichier), *args], input=entree, capture_output=True, text=True,
                          encoding="utf-8", cwd=tmp_path, env=env, timeout=120)


def test_programme_seul(tmp_path):
    from cybershield.printers import programme
    assert programme.build() == programme.build()
    r = lancer(tmp_path, "--demo")
    assert r.returncode == 0 and "Note F" in r.stdout, r.stdout + r.stderr
    assert len(list((tmp_path / "cybershield-rapports").iterdir())) == 3


def test_programme_questions(tmp_path):
    r = lancer(tmp_path, entree="8.8.8.8\n")
    assert r.returncode == 2 and "réseau privé" in r.stdout
    assert "accord" in lancer(tmp_path, entree="127.0.0.9\n\nnon\n").stdout
    r = lancer(tmp_path, entree="127.0.0.9\nAli, gérant\nnon\n")
    assert r.returncode == 0 and "Rapport :" in r.stdout


@pytest.mark.django_db
def test_page_et_telechargement(client):
    import hashlib
    page = client.get("/imprimantes").content.decode()
    fichier = client.get("/imprimantes/telecharger")
    assert fichier.status_code == 200 and "cybershield-imprimantes.pyz" in fichier["Content-Disposition"]
    assert hashlib.sha256(fichier.content).hexdigest() in page and "Telnet est ouvert" in page
    assert "/imprimantes" in client.get("/").content.decode()
    assert "Rapid7" in client.get("/actualites/votre-imprimante-peut-ouvrir-la-porte/").content.decode()
    assert client.get("/projets/controle-des-imprimantes/").status_code == 200
