"""Bouclier Rancon : tout se passe dans des dossiers provisoires."""

import json
import os
import subprocess
import sys

import pytest

from cybershield.rancon import coeur, demo, programme, sauvegarde


@pytest.fixture
def base(tmp_path):
    d = tmp_path / "docs"
    (d / "sous").mkdir(parents=True)
    for i in range(40):
        (d / "sous" / f"note-{i}.txt").write_text(f"bonjour {i}\n" * 20)
    return d


def test_pieges(base):
    (base / coeur.PIEGES[1]).write_text("fichier du client")
    p = coeur.poser(base)
    assert len(p) == 5 and (base / coeur.PIEGES[1]).read_text() == "fichier du client"
    assert coeur.poser(base) == p
    s = coeur.Surveillance(base, p)
    assert s.tour(0) == []
    cible = next(iter(p))
    os.utime(base / cible, (1, 1))                 # date changee, meme contenu : pas d'alerte
    assert s.tour(1) == []
    (base / cible).write_text("x")
    a = s.tour(2)
    assert [x.regle for x in a] == ["piege"] and a[0].niveau == "ELEVEE" and s.tour(3) == []
    assert coeur.retirer(base, p) == (4, 1) and (base / cible).exists() and (base / coeur.PIEGES[1]).exists()


def test_piege_change_avant_demarrage(base):
    p = coeur.poser(base)
    (base / next(iter(p))).unlink()
    assert coeur.Surveillance(base, p).tour(0)[0].regle == "piege"


def test_retirer_refuse_les_autres(base):
    (base.parent / "important.txt").write_text("x")
    assert coeur.retirer(base, {"../important.txt": coeur.empreinte(base.parent / "important.txt"), "sous/note-1.txt": coeur.empreinte(base / "sous/note-1.txt")}) == (0, 0)
    assert (base / "sous/note-1.txt").exists()


@pytest.mark.parametrize("renomme", [True, False])
def test_chiffrement(base, renomme):
    s = coeur.Surveillance(base, {})
    s.tour(0)
    for i in range(5):
        f = base / "sous" / f"note-{i}.txt"
        f.write_bytes(os.urandom(500))
        if renomme:
            f.rename(str(f) + ".xyz")
    assert [x.regle for x in s.tour(1)] == ["chiffrement"]


def test_travail_normal(base):
    s = coeur.Surveillance(base, {})
    s.tour(0)
    for i in range(100):
        (base / f"nouveau-{i}.txt").write_text("copie")
    assert s.tour(1) == []
    for i in range(19):
        (base / f"nouveau-{i}.txt").write_text("modifie par un employe")
    assert s.tour(2) == []
    assert s.tour(20) == []
    for i in range(25):
        (base / f"nouveau-{i}.txt").write_text("remplacement en masse")
    a = s.tour(21)
    assert [(x.regle, x.niveau) for x in a] == [("masse", "MOYENNE")]


def test_abime(tmp_path):
    f = tmp_path / "a.pdf"
    for contenu, attendu in ((b"%PDF-1.4", False), (os.urandom(200).replace(b"%PDF", b""), True), (b"", False)):
        f.write_bytes(contenu)
        assert coeur.abime(f) is attendu
    t = tmp_path / "t.txt"
    t.write_bytes("été à Djibouti\r\n".encode("cp1252"))
    assert not coeur.abime(t)


def test_dossier_disparu(base):
    s = coeur.Surveillance(base, {})
    base.rename(base.parent / "ailleurs")
    with pytest.raises(FileNotFoundError):
        s.tour(1)


def test_sauvegarde(base, tmp_path):
    copie, _ = sauvegarde.sauver(base, tmp_path / "usb")
    assert sauvegarde.trouver(tmp_path / "usb") == copie and sauvegarde.tester(copie).fiable
    b = sauvegarde.restaurer(copie, tmp_path / "neuf")
    assert b.bons == 40 and (tmp_path / "neuf/sous/note-3.txt").read_text() == (base / "sous/note-3.txt").read_text()
    with pytest.raises(ValueError, match="vide"):
        sauvegarde.restaurer(copie, base)
    with pytest.raises(ValueError, match="dans le dossier"):
        sauvegarde.sauver(base, base / "sous" / "copie")
    (copie / "fichiers/sous/note-1.txt").write_text("change")
    (copie / "fichiers/sous/note-2.txt").unlink()
    b = sauvegarde.tester(copie)
    assert (len(b.differents), len(b.manquants), b.bons, b.fiable) == (1, 1, 38, False)
    assert programme.rapport_test(b, "x").niveau == "ELEVEE"


def test_sauvegarde_deja_abimee(base, tmp_path):
    (base / "facture.pdf").write_bytes(b"\x00" * 300)
    copie, _ = sauvegarde.sauver(base, tmp_path / "usb")
    b = sauvegarde.tester(copie)
    assert b.bons == b.total and b.illisibles == ["facture.pdf"] and not b.fiable


@pytest.mark.parametrize("nom", ["../dehors.txt", "/tmp/dehors.txt", "a/../../b"])
def test_liste_piegee(base, tmp_path, nom):
    copie, _ = sauvegarde.sauver(base, tmp_path / "usb")
    (copie / sauvegarde.LISTE).write_text(json.dumps({"fichiers": {nom: "x"}}))
    with pytest.raises(ValueError, match="abîmée"):
        sauvegarde.tester(copie)
    (copie / sauvegarde.LISTE).unlink()
    with pytest.raises(ValueError, match="complète"):
        sauvegarde.trouver(tmp_path / "usb")


def test_simulation_enfermee(base, tmp_path):
    with pytest.raises(ValueError):
        demo.Simulation(base, {"sous/note-1.txt": "x"})
    entreprise, connus = demo.creer(tmp_path)
    vrai = entreprise / "vrai.txt"
    vrai.write_text("important")
    (entreprise / "Stock/stock-001.txt").write_text("modifie depuis")
    a = demo.Simulation(entreprise, connus, pause=0)
    a.start()
    a.join(20)
    assert len(connus) == 120 and len(a.touches) == 119 and vrai.read_text() == "important" and (entreprise / "Stock/stock-001.txt").read_text() == "modifie depuis"


def test_demo_complete(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr("builtins.input", lambda *_: "")
    monkeypatch.setattr(demo.tempfile, "tempdir", str(tmp_path))
    r = programme.demonstration()
    assert r.niveau == "BON" and "120 sur 120" in dict(r.infos)["Documents retrouvés"] and list(tmp_path.iterdir()) == []


def test_pyz(tmp_path):
    f = tmp_path / programme.NOM_FICHIER
    f.write_bytes(programme.construire())
    assert programme.construire() == f.read_bytes()
    d = tmp_path / "Mes docs"
    d.mkdir()
    (d / "a.txt").write_text("bonjour")

    def va(*a):
        return subprocess.run([sys.executable, "-S", str(f), *a], capture_output=True, text=True, encoding="utf-8", timeout=60, input="0\n",
                              env={**os.environ, "HOME": str(tmp_path / "h"), "USERPROFILE": str(tmp_path / "h"), "PYTHONIOENCODING": "utf-8"})
    assert va("pieges", str(d)).returncode == 0
    r = va("sauver", str(d), str(tmp_path / "usb"))
    assert r.returncode == 0 and "fiable" in r.stdout, r.stdout + r.stderr
    assert va("retirer", str(d)).returncode == 0 and [p.name for p in d.iterdir()] == ["a.txt"]
    assert va("restaurer", str(tmp_path / "usb"), str(tmp_path / "neuf")).returncode == 0
    assert va("demo", "/etc").returncode == 2 and va("surveiller", "/absent").returncode == 1
    assert "Quitter" in va().stdout


def test_dans_la_console(monkeypatch, tmp_path, capsys):
    from cybershield.console import programme as console
    reponses = iter(["8", "0", "0"])
    monkeypatch.setattr("builtins.input", lambda *_: next(reponses))
    assert console.main([]) == 0
    texte = capsys.readouterr().out
    assert "Bouclier Rançon" in texte and "Voir la démo guidée" in texte and "Retour à la console" in texte and texte.count("À bientôt") == 1
    f = tmp_path / console.NOM_FICHIER
    f.write_bytes(console.construire())
    env = {**os.environ, "HOME": str(tmp_path), "USERPROFILE": str(tmp_path), "PYTHONIOENCODING": "utf-8"}

    def va(*a, entrees=""):
        return subprocess.run([sys.executable, "-S", str(f), *a], capture_output=True, text=True, encoding="utf-8", timeout=90, input=entrees, env=env)
    r = va("rancon", "demo", entrees="\n" * 8)
    assert r.returncode == 0 and "120 sur 120" in r.stdout, r.stdout + r.stderr
    assert va("rancon", "inconnu").returncode == 2 and "cybershield-console.pyz rancon" in va("rancon", "inconnu").stdout
    assert va("8").returncode == 2


@pytest.mark.django_db
def test_page_du_site(client):
    page = client.get("/bouclier-rancon").content.decode()
    assert "bouclier-rancon.mp4" in page and "/console/telecharger" in page and "Version Windows en préparation" in page
    assert "/bouclier-rancon" in client.get("/").content.decode()
    assert client.get("/projets/bouclier-rancon/").status_code == 200
    assert "INTERPOL" in client.get("/actualites/si-on-vous-attaque-cette-nuit/").content.decode()
    from django.contrib.staticfiles import finders
    assert os.path.getsize(finders.find("bouclier-rancon.mp4")) < 4_000_000 and finders.find("bouclier-rancon.webp")
