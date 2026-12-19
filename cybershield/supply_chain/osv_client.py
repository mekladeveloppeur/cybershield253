"""
Cyber Shield 253 - Module Supply Chain Audit
Fichier : osv_client.py

Recherche des vulnerabilites connues (CVE, GHSA, PYSEC...) dans la base ouverte OSV.dev.
Seuls le nom, l'ecosysteme et la version des paquets sont envoyes : le code source
du projet ne quitte jamais la machine.
"""

from __future__ import annotations

import math
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, asdict

import requests

from .http import DiskCache, TIMEOUT, make_session
from .parsers import Dependency, normalize_pypi_name
from .versions import LooseVersion, is_newer

OSV_API = "https://api.osv.dev/v1"
BATCH_SIZE = 500
SEVERITY_ORDER = {"CRITIQUE": 4, "ELEVEE": 3, "MOYENNE": 2, "FAIBLE": 1, "INCONNUE": 0}


@dataclass
class Vulnerability:
    id: str
    package: str
    ecosystem: str
    version: str
    source_file: str
    summary: str = ""
    aliases: list[str] = field(default_factory=list)
    severity: str = "INCONNUE"
    cvss_score: float | None = None
    cvss_vector: str | None = None
    fixed_version: str | None = None
    references: list[str] = field(default_factory=list)
    published: str | None = None

    @property
    def cve(self) -> str | None:
        ids = [self.id] + self.aliases
        return next((i for i in ids if i.startswith("CVE-")), None)

    @property
    def rank(self) -> int:
        return SEVERITY_ORDER.get(self.severity, 0)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["cve"] = self.cve
        return d


# ------------------------------------------------------------ CVSS v3.x

_W = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "CIA": {"H": 0.56, "L": 0.22, "N": 0.0},
}


def _roundup(x: float) -> float:
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss3_base_score(vector: str) -> float | None:
    """Calcule le score de base CVSS 3.0 / 3.1 a partir d'un vecteur."""
    try:
        metrics = dict(part.split(":", 1) for part in vector.split("/")[1:])
        scope_changed = metrics["S"] == "C"
        pr = {"N": 0.85, "L": 0.68 if scope_changed else 0.62,
              "H": 0.5 if scope_changed else 0.27}[metrics["PR"]]
        c, i, a = (_W["CIA"][metrics[k]] for k in ("C", "I", "A"))
        iss = 1 - (1 - c) * (1 - i) * (1 - a)
        if scope_changed:
            impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        else:
            impact = 6.42 * iss
        exploitability = 8.22 * _W["AV"][metrics["AV"]] * _W["AC"][metrics["AC"]] * pr * _W["UI"][metrics["UI"]]
        if impact <= 0:
            return 0.0
        total = 1.08 * (impact + exploitability) if scope_changed else impact + exploitability
        return _roundup(min(total, 10))
    except (KeyError, ValueError, IndexError):
        return None


def score_to_severity(score: float | None) -> str:
    if score is None:
        return "INCONNUE"
    if score >= 9.0:
        return "CRITIQUE"
    if score >= 7.0:
        return "ELEVEE"
    if score >= 4.0:
        return "MOYENNE"
    if score > 0:
        return "FAIBLE"
    return "INCONNUE"


_LABEL_SEVERITY = {
    "CRITICAL": "CRITIQUE", "HIGH": "ELEVEE", "MODERATE": "MOYENNE",
    "MEDIUM": "MOYENNE", "LOW": "FAIBLE",
}


# --------------------------------------------------------------- client

class OSVClient:
    def __init__(self, session: requests.Session | None = None, use_cache: bool = True, workers: int = 8):
        self.session = session or make_session()
        self.cache = DiskCache("osv", enabled=use_cache)
        self.workers = workers

    # 1) quels identifiants de vulnerabilites touchent chaque paquet ?
    def _query_batch(self, deps: list[Dependency]) -> list[list[str]]:
        results: list[list[str]] = []
        for start in range(0, len(deps), BATCH_SIZE):
            chunk = deps[start:start + BATCH_SIZE]
            queries = [{"package": {"name": d.name, "ecosystem": d.ecosystem}, "version": d.version}
                       for d in chunk]
            resp = self.session.post(f"{OSV_API}/querybatch", json={"queries": queries}, timeout=TIMEOUT)
            resp.raise_for_status()
            for item in resp.json().get("results", []):
                results.append([v["id"] for v in item.get("vulns", [])])
        return results

    # 2) details complets d'une vulnerabilite
    def get_vuln(self, vuln_id: str) -> dict:
        cached = self.cache.get(vuln_id)
        if cached is not None:
            return cached
        resp = self.session.get(f"{OSV_API}/vulns/{vuln_id}", timeout=TIMEOUT)
        resp.raise_for_status()
        data = resp.json()
        self.cache.set(vuln_id, data)
        return data

    def scan(self, deps: list[Dependency]) -> tuple[list[Vulnerability], list[str]]:
        """Renvoie (vulnerabilites trouvees, erreurs)."""
        errors: list[str] = []
        queryable = [d for d in deps if d.pinned and d.version]
        if not queryable:
            return [], errors

        try:
            id_lists = self._query_batch(queryable)
        except requests.RequestException as exc:
            return [], [f"Base OSV injoignable : {exc}"]

        unique_ids = sorted({i for ids in id_lists for i in ids})
        details: dict[str, dict] = {}

        def fetch(vid: str):
            try:
                details[vid] = self.get_vuln(vid)
            except requests.RequestException as exc:
                errors.append(f"Details indisponibles pour {vid} : {exc}")
                details[vid] = {"id": vid}

        with ThreadPoolExecutor(max_workers=self.workers) as pool:
            list(pool.map(fetch, unique_ids))

        vulns = [build_vulnerability(details[vid], dep)
                 for dep, ids in zip(queryable, id_lists) for vid in ids]
        vulns = deduplicate(vulns)
        vulns.sort(key=lambda v: (-v.rank, -(v.cvss_score or 0), v.package))
        return vulns, errors


def _preference(v: "Vulnerability") -> tuple:
    # on garde de preference l'avis GitHub (GHSA) avec score CVSS, sinon le plus grave
    return (v.cvss_score is not None, v.id.startswith("GHSA-"), v.rank, len(v.aliases))


def deduplicate(vulns: list["Vulnerability"]) -> list["Vulnerability"]:
    """Fusionne les doublons : une meme faille publiee sous plusieurs identifiants
    (GHSA, PYSEC, CVE...) pour le meme paquet n'est comptee qu'une fois."""
    groups: dict[tuple, list[Vulnerability]] = {}
    for v in vulns:
        groups.setdefault((v.ecosystem, v.package, v.version), []).append(v)

    kept: list[Vulnerability] = []
    for items in groups.values():
        clusters: list[tuple[set, list]] = []
        for v in items:
            ids = {v.id, *v.aliases}
            merged = [c for c in clusters if c[0] & ids]
            new_ids, members = set(ids), [v]
            for c in merged:
                new_ids |= c[0]
                members += c[1]
                clusters.remove(c)
            clusters.append((new_ids, members))
        for ids, members in clusters:
            best = max(members, key=_preference)
            best.aliases = sorted(i for i in ids if i != best.id)
            if not best.fixed_version:
                best.fixed_version = next((m.fixed_version for m in members if m.fixed_version), None)
            if best.severity == "INCONNUE":
                top = max(members, key=lambda m: m.rank)
                best.severity, best.cvss_score = top.severity, top.cvss_score or best.cvss_score
            kept.append(best)
    return kept


# ---------------------------------------------------------- conversion

def _same_package(affected_pkg: dict, dep: Dependency) -> bool:
    name = affected_pkg.get("name", "")
    if dep.ecosystem == "PyPI":
        return normalize_pypi_name(name) == dep.name
    return name.lower() == dep.name.lower()


def _fixed_version(data: dict, dep: Dependency) -> str | None:
    candidates = []
    for aff in data.get("affected", []):
        if not _same_package(aff.get("package", {}), dep):
            continue
        for rng in aff.get("ranges", []):
            for event in rng.get("events", []):
                fixed = event.get("fixed")
                if fixed and is_newer(fixed, dep.version):
                    candidates.append(fixed)
    if not candidates:
        return None
    return min(candidates, key=LooseVersion)


def _severity(data: dict, dep: Dependency) -> tuple[str, float | None, str | None]:
    # a) vecteur CVSS v3 -> score calcule
    for sev in data.get("severity", []):
        if sev.get("type") in ("CVSS_V3", "CVSS_V3_1") and str(sev.get("score", "")).startswith("CVSS:3"):
            score = cvss3_base_score(sev["score"])
            if score is not None:
                return score_to_severity(score), score, sev["score"]
    # b) niveau indique par la base d'origine (GitHub Advisory, etc.)
    labels = [data.get("database_specific", {}).get("severity")]
    for aff in data.get("affected", []):
        if _same_package(aff.get("package", {}), dep):
            labels.append(aff.get("database_specific", {}).get("severity"))
            labels.append(aff.get("ecosystem_specific", {}).get("severity"))
    for label in labels:
        if isinstance(label, str) and label.upper() in _LABEL_SEVERITY:
            return _LABEL_SEVERITY[label.upper()], None, None
    # c) vecteur CVSS v4 present mais non calcule
    for sev in data.get("severity", []):
        if sev.get("type") == "CVSS_V4":
            return "INCONNUE", None, sev.get("score")
    return "INCONNUE", None, None


def build_vulnerability(data: dict, dep: Dependency) -> Vulnerability:
    severity, score, vector = _severity(data, dep)
    summary = data.get("summary") or (data.get("details") or "").strip().split("\n")[0][:200]
    return Vulnerability(
        id=data.get("id", "?"),
        package=dep.name,
        ecosystem=dep.ecosystem,
        version=dep.version or "",
        source_file=dep.source_file,
        summary=summary,
        aliases=data.get("aliases", []),
        severity=severity,
        cvss_score=score,
        cvss_vector=vector,
        fixed_version=_fixed_version(data, dep),
        references=[r["url"] for r in data.get("references", []) if r.get("url")][:5],
        published=data.get("published"),
    )
