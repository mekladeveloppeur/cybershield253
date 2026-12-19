"""Tests de l'interface web (sans reseau : l'audit OSV est simule)."""

import io
import zipfile

import pytest

pytest.importorskip("flask")

from cybershield.supply_chain import audit as audit_mod
from cybershield.web import app as web
from cybershield.web.sources import SourceError, clone_repo, extract_zip
from test_supply_chain import FakeRegistry, FakeSession
from cybershield.supply_chain.osv_client import OSVClient


@pytest.fixture
def client(monkeypatch):
    real = audit_mod.run_audit

    def fake_run_audit(path, options=None, **kw):
        return real(path, options, osv_client=OSVClient(session=FakeSession(), use_cache=False),
                    registry_client=FakeRegistry())

    monkeypatch.setattr(web, "run_audit", fake_run_audit)
    web._reports.clear()
    web._hits.clear()
    web.app.config["TESTING"] = True
    return web.app.test_client()


def _zip(entries: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, content in entries.items():
            z.writestr(name, content)
    return buf.getvalue()


def test_home_and_health(client):
    assert "Cyber Shield 253" in client.get("/").get_data(as_text=True)
    assert client.get("/health").get_json()["status"] == "ok"
    assert client.get("/").headers["X-Frame-Options"] == "DENY"


def test_demo_report(client):
    resp = client.get("/demo")
    assert resp.status_code == 302
    page = client.get(resp.headers["Location"]).get_data(as_text=True)
    assert "CVE-2020-14343" in page and "Nouvel audit" in page
    assert "Dj1b0ut1Pr0d2025" not in page        # secrets masques


def test_zip_upload(client):
    data = _zip({"monprojet/requirements.txt": "pyyaml==5.3.1\n",
                 "monprojet/app.py": 'password = "Zk7#pQ2!vLm9xR4t"\n'})
    resp = client.post("/scan", data={"mode": "zip", "archive": (io.BytesIO(data), "monprojet.zip")},
                       content_type="multipart/form-data")
    assert resp.status_code == 302
    rid = resp.headers["Location"].rsplit("/", 1)[1]
    report = client.get(f"/rapport/{rid}/json").get_json()
    assert report["summary"]["vulnerabilities"]["CRITIQUE"] == 1
    assert report["summary"]["secrets"] == 1
    assert client.get(f"/rapport/{rid}/sbom").get_json()["bomFormat"] == "CycloneDX"


def test_manifest_upload(client):
    resp = client.post("/scan", data={"mode": "files",
                                      "manifests": [(io.BytesIO(b"pyyaml==5.3.1\n"), "requirements.txt")]},
                       content_type="multipart/form-data")
    assert resp.status_code == 302


def test_bad_repo_url(client):
    resp = client.post("/scan", data={"mode": "repo", "repo_url": "file:///etc/passwd"})
    assert resp.status_code == 400 and "Adresse non accept" in resp.get_data(as_text=True)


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


def test_unknown_report(client):
    assert client.get("/rapport/inexistant").status_code == 404


def test_any_requirements_name(client):
    resp = client.post("/scan", data={"mode": "files",
                                      "manifests": [(io.BytesIO(b"pyyaml==5.3.1\n"), "1-requirements-prod.txt")]},
                       content_type="multipart/form-data")
    assert resp.status_code == 302
