"""Tests du module Supply Chain Audit (aucun acces reseau : les API sont simulees)."""

import json
from pathlib import Path

import pytest

from cybershield.supply_chain.audit import AuditOptions, run_audit
from cybershield.supply_chain.osv_client import OSVClient, build_vulnerability, cvss3_base_score
from cybershield.supply_chain.outdated import OutdatedPackage
from cybershield.supply_chain.parsers import Dependency, collect_dependencies, normalize_pypi_name
from cybershield.supply_chain.report import render_html, write_reports
from cybershield.supply_chain.sbom import build_sbom, purl
from cybershield.supply_chain.secret_scanner import scan_text
from cybershield.supply_chain.versions import is_newer

DEMO = Path(__file__).resolve().parent.parent / "examples" / "projet-demo-vulnerable"

PYYAML_VULN = {
    "id": "GHSA-8q59-q68h-6hv4",
    "summary": "Improper Input Validation in PyYAML",
    "aliases": ["CVE-2020-14343"],
    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
    "affected": [{
        "package": {"ecosystem": "PyPI", "name": "PyYAML"},
        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "5.4"}]}],
    }],
    "references": [{"type": "WEB", "url": "https://nvd.nist.gov/vuln/detail/CVE-2020-14343"}],
}
LODASH_VULN = {
    "id": "GHSA-35jh-r3h4-6jhm",
    "summary": "Command Injection in lodash",
    "aliases": ["CVE-2021-23337"],
    "database_specific": {"severity": "HIGH"},
    "affected": [{
        "package": {"ecosystem": "npm", "name": "lodash"},
        "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}],
    }],
}


class FakeResponse:
    def __init__(self, payload, status=200):
        self.payload, self.status_code = payload, status

    def json(self):
        return self.payload

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(self.status_code)


class FakeSession:
    """Simule l'API OSV : PyYAML 5.3.1 et lodash 4.17.15 sont vulnerables."""
    vulns = {"GHSA-8q59-q68h-6hv4": PYYAML_VULN, "GHSA-35jh-r3h4-6jhm": LODASH_VULN}

    def post(self, url, json=None, timeout=None):
        results = []
        for q in json["queries"]:
            name = q["package"]["name"]
            if name == "pyyaml" and q["version"] == "5.3.1":
                results.append({"vulns": [{"id": "GHSA-8q59-q68h-6hv4"}]})
            elif name == "lodash":
                results.append({"vulns": [{"id": "GHSA-35jh-r3h4-6jhm"}]})
            else:
                results.append({})
        return FakeResponse({"results": results})

    def get(self, url, timeout=None):
        return FakeResponse(self.vulns[url.rsplit("/", 1)[1]])


class FakeRegistry:
    def scan(self, deps):
        return [OutdatedPackage("django", "PyPI", "3.2.0", "5.2.9", "backend/requirements.txt", 2)], []


# ---------------------------------------------------------------- parsers

def test_normalize_pypi_name():
    assert normalize_pypi_name("Django_REST.framework") == "django-rest-framework"


def test_collect_demo_dependencies():
    deps, errors = collect_dependencies(DEMO)
    names = {(d.ecosystem, d.name) for d in deps}
    assert ("PyPI", "pyyaml") in names
    assert ("npm", "lodash") in names
    assert ("Packagist", "laravel/framework") in names
    celery = next(d for d in deps if d.name == "celery")
    assert celery.pinned is False and celery.version is None
    assert errors == []


def test_ignores_node_modules(tmp_path):
    (tmp_path / "node_modules" / "x").mkdir(parents=True)
    (tmp_path / "node_modules" / "x" / "package.json").write_text('{"dependencies":{"evil":"1.0.0"}}')
    (tmp_path / "requirements.txt").write_text("flask==2.0.0\n")
    deps, _ = collect_dependencies(tmp_path)
    assert [d.name for d in deps] == ["flask"]


# ------------------------------------------------------------------- OSV

def test_cvss_scores():
    assert cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N") == 6.1
    assert cvss3_base_score("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N") == 5.5
    assert cvss3_base_score("invalide") is None


def test_build_vulnerability():
    dep = Dependency("pyyaml", "5.3.1", "PyPI", "requirements.txt")
    v = build_vulnerability(PYYAML_VULN, dep)
    assert v.severity == "CRITIQUE" and v.cvss_score == 9.8
    assert v.fixed_version == "5.4"
    assert v.cve == "CVE-2020-14343"


def test_severity_from_database_label():
    dep = Dependency("lodash", "4.17.15", "npm", "package-lock.json")
    v = build_vulnerability(LODASH_VULN, dep)
    assert v.severity == "ELEVEE" and v.fixed_version == "4.17.21"


def test_osv_scan_with_fake_api():
    deps = [Dependency("pyyaml", "5.3.1", "PyPI", "r.txt"), Dependency("lodash", "4.17.15", "npm", "p.json"),
            Dependency("flask", "2.3.0", "PyPI", "r.txt"), Dependency("celery", None, "PyPI", "r.txt", pinned=False)]
    vulns, errors = OSVClient(session=FakeSession(), use_cache=False).scan(deps)
    assert [v.package for v in vulns] == ["pyyaml", "lodash"]   # tri par gravite
    assert errors == []


# --------------------------------------------------------------- secrets

def test_secret_detection():
    aws = "AKIA" + "IOSFODNN7" + "EXAMPLE"
    gh = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
    key = "-----BEGIN RSA " + "PRIVATE KEY-----"
    text = "\n".join([
        f'aws = "{aws}"',
        f"token = '{gh}'",
        key,
        'password = "Zk7#pQ2!vLm9xR4t"',
        'password = "changeme123"',               # valeur factice -> ignoree
        f'ignored = "{aws}"  # cybershield:ignore',
    ])
    rules = [f.rule_id for f in scan_text(text, "app/config.py")]
    assert rules.count("aws-access-key") == 1
    assert "github-token" in rules and "private-key" in rules
    assert rules.count("generic-secret") == 1


def test_secrets_are_masked():
    findings = scan_text('db = "postgresql://admin:SuperSecret99@db:5432/app"', "x.py")
    assert findings and "SuperSecret99" not in findings[0].masked


# ------------------------------------------------------------ SBOM, audit

def test_purl():
    assert purl(Dependency("@babel/core", "7.0.0", "npm", "p")) == "pkg:npm/%40babel/core@7.0.0"
    assert purl(Dependency("laravel/framework", "8.0.0", "Packagist", "c")) == "pkg:composer/laravel/framework@8.0.0"


def test_versions():
    assert is_newer("5.4", "5.3.1") and is_newer("4.17.21", "4.17.15")
    assert not is_newer("1.0.0", "1.0.0")


def test_full_audit_and_reports(tmp_path):
    result = run_audit(DEMO, AuditOptions(use_cache=False),
                       osv_client=OSVClient(session=FakeSession(), use_cache=False),
                       registry_client=FakeRegistry())
    assert len(result.vulnerabilities) == 2
    assert len(result.secrets) >= 3
    assert result.grade in ("D", "F")
    sbom = build_sbom("demo", result.dependencies, result.vulnerabilities)
    assert sbom["bomFormat"] == "CycloneDX" and sbom["vulnerabilities"]
    files = write_reports(result, tmp_path)
    data = json.loads(files["json"].read_text(encoding="utf-8"))
    assert data["summary"]["vulnerabilities"]["CRITIQUE"] == 1
    html = render_html(result)
    assert "CVE-2020-14343" in html and "Dj1b0ut1Pr0d2025" not in html


def test_cli_offline(tmp_path):
    from cybershield.cli import main
    code = main(["scan", str(DEMO), "-o", str(tmp_path), "--offline", "-q", "--fail-on", "critique"])
    assert code == 1   # cle AWS = secret critique


def test_duplicates_are_merged():
    from cybershield.supply_chain.osv_client import Vulnerability, deduplicate
    ghsa = Vulnerability("GHSA-wvqv-fj8w-qmhm", "django", "PyPI", "3.2.0", "r.txt",
                         aliases=["CVE-2025-1111"], severity="ELEVEE", cvss_score=7.5, fixed_version="5.2.17")
    pysec = Vulnerability("PYSEC-2026-4035", "django", "PyPI", "3.2.0", "r.txt",
                          aliases=["CVE-2025-1111", "GHSA-wvqv-fj8w-qmhm"], severity="INCONNUE")
    other = Vulnerability("GHSA-xxxx-yyyy-zzzz", "django", "PyPI", "3.2.0", "r.txt", severity="MOYENNE")
    kept = deduplicate([pysec, ghsa, other])
    assert len(kept) == 2
    merged = next(v for v in kept if v.id == "GHSA-wvqv-fj8w-qmhm")
    assert "PYSEC-2026-4035" in merged.aliases and merged.cve == "CVE-2025-1111"


def _audit(tmp_path, files, session=None):
    for name, content in files.items():
        (tmp_path / name).write_text(content, encoding="utf-8")
    return run_audit(tmp_path, osv_client=OSVClient(session=session or FakeSession(), use_cache=False), registry_client=FakeRegistry())


def test_no_grade_when_nothing_was_checked(tmp_path):
    """Un A sans rien avoir verifie serait trompeur."""
    from cybershield.supply_chain.report import render_html
    for files, word in (({"main.py": "print(1)"}, "Aucun fichier de dépendances"),
                        ({"requirements.txt": "pyyaml>=5\nrequests\n"}, "Aucune version exacte")):
        folder = tmp_path / word.split()[1]
        folder.mkdir()
        result = _audit(folder, files)
        assert (result.grade, result.score) == ("?", None) and word in result.not_graded
        html = render_html(result)
        assert "Note non attribuée" in html and "100 / 100" not in html and "Aucune vulnérabilité connue" not in html


def test_no_grade_when_database_is_down(tmp_path):
    import requests

    class Down:
        headers = {}

        def __getattr__(self, name):
            def fail(*a, **k):
                raise requests.ConnectionError("coupure")
            return fail
    result = _audit(tmp_path, {"requirements.txt": "pyyaml==5.3.1\n"}, Down())
    assert result.grade == "?" and "pas répondu" in result.not_graded


def test_grade_kept_and_warning_for_unpinned(tmp_path):
    from cybershield.supply_chain.report import render_html
    result = _audit(tmp_path, {"requirements.txt": "pyyaml==5.3.1\nflask\n"})
    assert result.grade in "ABCDF" and "1 dépendance(s) sur 2 sans version exacte" in render_html(result)


def test_pyproject(tmp_path):
    (tmp_path / "pyproject.toml").write_text('''[project]
dependencies = ["requests==2.19.0", "jinja2>=3.1", "Django>=5,<6; python_version > '3.10'", "x @ https://exemple.com/x.zip"]
[project.optional-dependencies]
dev = ["pytest[extra]==8.0.0"]
[tool.poetry.dependencies]
python = "^3.11"
flask = "2.0.1"
numpy = "^1.26"
rich = {version = "13.0.0", extras = ["x"]}
''', encoding="utf-8")
    deps, errors = collect_dependencies(tmp_path)
    assert not errors and {d.name: d.version for d in deps} == {
        "requests": "2.19.0", "jinja2": None, "django": None, "pytest": "8.0.0", "flask": "2.0.1", "numpy": None, "rich": "13.0.0"}


def test_no_green_line_without_versions(tmp_path):
    from cybershield.supply_chain.report import render_html
    assert "sont à jour" not in render_html(_audit(tmp_path, {"main.py": "print(1)"}))
