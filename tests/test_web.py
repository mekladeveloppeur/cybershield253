"""Tests de l'interface web (sans reseau : l'audit OSV est simule)."""

import io
import zipfile

import pytest

pytest.importorskip("django")

from cybershield.supply_chain import audit as audit_mod
from django.core.files.uploadedfile import SimpleUploadedFile

from cybershield.web.audit import views as web
from cybershield.web.sources import SourceError, clone_repo, extract_zip
from test_supply_chain import FakeRegistry, FakeSession
from cybershield.supply_chain.osv_client import OSVClient


pytestmark = pytest.mark.django_db


@pytest.fixture
def visiteur(client, monkeypatch):
    real = audit_mod.run_audit

    def fake_run_audit(path, options=None, **kw):
        return real(path, options, osv_client=OSVClient(session=FakeSession(), use_cache=False),
                    registry_client=FakeRegistry())

    monkeypatch.setattr(web, "run_audit", fake_run_audit)
    web._rapports.clear()
    web.audits_par_heure.passages.clear()
    return client


def _zip(entries: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, content in entries.items():
            z.writestr(name, content)
    return buf.getvalue()


def test_home_and_health(visiteur):
    assert "Cyber Shield 253" in visiteur.get("/").content.decode()
    assert visiteur.get("/health", headers={"host": "sonde.interne"}).json()["status"] == "ok"
    assert visiteur.get("/").headers["X-Frame-Options"] == "DENY"


def test_demo_report(visiteur):
    resp = visiteur.get("/demo")
    assert resp.status_code == 302
    page = visiteur.get(resp.headers["Location"]).content.decode()
    assert "CVE-2020-14343" in page and "Nouvel audit" in page
    assert "Dj1b0ut1Pr0d2025" not in page        # secrets masques


def test_zip_upload(visiteur):
    data = _zip({"monprojet/requirements.txt": "pyyaml==5.3.1\n",
                 "monprojet/app.py": 'password = "Zk7#pQ2!vLm9xR4t"\n'})
    resp = visiteur.post("/scan", data={"mode": "zip", "archive": SimpleUploadedFile("monprojet.zip", data)})
    assert resp.status_code == 302
    rid = resp.headers["Location"].rsplit("/", 1)[1]
    report = visiteur.get(f"/rapport/{rid}/json").json()
    assert report["summary"]["vulnerabilities"]["CRITIQUE"] == 1
    assert report["summary"]["secrets"] == 1
    assert visiteur.get(f"/rapport/{rid}/sbom").json()["bomFormat"] == "CycloneDX"


def test_manifest_upload(visiteur):
    resp = visiteur.post("/scan", data={"mode": "files",
                                      "manifests": [SimpleUploadedFile("requirements.txt", b"pyyaml==5.3.1\n")]})
    assert resp.status_code == 302


def test_bad_repo_url(visiteur):
    resp = visiteur.post("/scan", data={"mode": "repo", "repo_url": "file:///etc/passwd"})
    assert resp.status_code == 400 and "Adresse non accept" in resp.content.decode()


def test_zip_slip_rejected(tmp_path):
    zpath = tmp_path / "evil.zip"
    zpath.write_bytes(_zip({"../../evil.txt": "x"}))
    dest = tmp_path / "out"
    dest.mkdir()
    with pytest.raises(SourceError):
        extract_zip(zpath, dest)
    assert not (tmp_path.parent / "evil.txt").exists()


@pytest.mark.parametrize("url", ["http://github.com/a/b", "https://evil.com/a/b",
                                 "https://github.com/a/b;rm -rf /", "https://github.com/--upload-pack=x/b"])
def test_repo_url_validation(tmp_path, url):
    with pytest.raises(SourceError):
        clone_repo(url, tmp_path)


def test_unknown_report(visiteur):
    assert visiteur.get("/rapport/inexistant").status_code == 404


def test_any_requirements_name(visiteur):
    resp = visiteur.post("/scan", data={"mode": "files",
                                      "manifests": [SimpleUploadedFile("1-requirements-prod.txt", b"pyyaml==5.3.1\n")]})
    assert resp.status_code == 302


def _member(name, link=False):
    info = zipfile.ZipInfo(name)
    if link:
        info.create_system, info.external_attr = 3, 0o120777 << 16
    return info


def _locked() -> bytes:
    raw = bytearray(_zip({"requirements.txt": "a==1"}))
    raw[6] |= 1
    raw[raw.find(b"PK\x01\x02") + 8] |= 1
    return bytes(raw)


@pytest.mark.parametrize("data, message", [
    (_zip({"../../etc/x": "x"}), "chemin de fichier dangereux"), (_zip({"/etc/x": "x"}), "chemin de fichier dangereux"),
    (_locked(), "protégée par un mot de passe"), (b"MZ" + b"x" * 500, "pas une archive ZIP valide"),
    (_zip({"a.txt": "x" * 5000})[:-1].replace(b"x", b"y", 1)[:80], "pas une archive ZIP valide"),
    (_zip({"a": "x", "a/b.txt": "y"}), "Archive illisible"), (_zip({"n" * 300: "x"}), "Archive illisible"),
], ids=["remonte", "absolu", "mot-de-passe", "faux-zip", "coupe", "conflit", "nom-long"])
def test_hostile_archives(visiteur, data, message):
    """Une archive piegee donne toujours un message clair, jamais une erreur 500."""
    resp = visiteur.post("/scan", {"mode": "zip", "archive": SimpleUploadedFile("x.zip", data)})
    assert resp.status_code == 400 and message in resp.content.decode()


def test_corrupted_member(visiteur):
    raw = bytearray(_zip({"requirements.txt": "pyyaml==5.3.1\n" * 50}))
    raw[60] ^= 0xFF
    resp = visiteur.post("/scan", {"mode": "zip", "archive": SimpleUploadedFile("x.zip", bytes(raw))})
    assert resp.status_code == 400 and "Archive illisible" in resp.content.decode()


def test_symlink_is_not_followed(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(_member("lien", True), "/etc/passwd")
        z.writestr("a.txt", "x")
    (tmp_path / "l.zip").write_bytes(buf.getvalue())
    (tmp_path / "o").mkdir()
    dossier = extract_zip(tmp_path / "l.zip", tmp_path / "o")
    assert [p.name for p in dossier.iterdir()] == ["a.txt"]


def test_old_tab_still_works(visiteur):
    """Envoi depuis un onglet ouvert avant une mise a jour ou une connexion : pas d'erreur 403."""
    from django.test import Client
    strict = Client(enforce_csrf_checks=True)
    resp = strict.post("/scan", {"mode": "zip", "archive": SimpleUploadedFile("p.zip", _zip({"requirements.txt": "pyyaml==5.3.1"}))})
    assert resp.status_code == 302
    expire = strict.post("/gestion/login/", {"username": "x", "password": "y"})
    assert expire.status_code == 403 and "Cette page a expiré" in expire.content.decode()


def test_zip_bomb(visiteur):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for i in range(4):
            z.writestr(f"zero{i}.bin", bytes(40 * 1024 * 1024))
    resp = visiteur.post("/scan", {"mode": "zip", "archive": SimpleUploadedFile("b.zip", buf.getvalue())})
    assert resp.status_code == 400 and "trop volumineuse" in resp.content.decode()
