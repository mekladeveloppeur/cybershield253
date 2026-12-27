"""
Cyber Shield 253 - Module Supply Chain Audit
Fichier : audit.py

Orchestration de l'audit complet et calcul du score de risque (0-100, note A-F).
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from cybershield import __version__
from .osv_client import OSVClient, Vulnerability
from .outdated import OutdatedPackage, RegistryClient
from .parsers import Dependency, collect_dependencies
from .sbom import build_sbom
from .secret_scanner import SecretFinding, scan_secrets
from .versions import is_newer

# Penalites par constat (plafonnees par categorie pour garder un score lisible)
PENALTIES = {
    "vuln": {"CRITIQUE": 25, "ELEVEE": 12, "MOYENNE": 5, "FAIBLE": 1, "INCONNUE": 3},
    "secret": {"CRITIQUE": 25, "ELEVEE": 15, "MOYENNE": 5, "FAIBLE": 1},
    "outdated": {"MAJEUR": 2, "MINEUR": 0.5},
    "unpinned": 0.5,
}
CAPS = {"vuln": 60, "secret": 50, "outdated": 15, "unpinned": 5}


@dataclass
class AuditOptions:
    check_vulns: bool = True
    check_outdated: bool = True
    check_secrets: bool = True
    use_cache: bool = True


@dataclass
class AuditResult:
    project: str
    path: str
    started_at: str
    duration_s: float = 0.0
    dependencies: list[Dependency] = field(default_factory=list)
    vulnerabilities: list[Vulnerability] = field(default_factory=list)
    outdated: list[OutdatedPackage] = field(default_factory=list)
    secrets: list[SecretFinding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    checks: dict = field(default_factory=dict)
    sbom: dict = field(default_factory=dict)

    @property
    def unpinned(self) -> list[Dependency]:
        return [d for d in self.dependencies if not d.pinned]

    def count_by_severity(self, items) -> dict:
        counts = {"CRITIQUE": 0, "ELEVEE": 0, "MOYENNE": 0, "FAIBLE": 0, "INCONNUE": 0}
        for item in items:
            counts[item.severity] = counts.get(item.severity, 0) + 1
        return counts

    @property
    def verified(self) -> int:
        """Dependances reellement comparees a la base de vulnerabilites : il faut une version exacte."""
        return len(self.dependencies) - len(self.unpinned)

    @property
    def not_graded(self) -> str:
        """Raison pour laquelle aucune note n'est donnee. Rien verifie ne veut pas dire sans danger."""
        if self.checks.get("vulnerabilities") is False:
            return "La base de vulnérabilités n'a pas répondu : les dépendances n'ont pas été vérifiées. Relancez l'audit."
        if "vulnerabilities" not in self.checks:
            return ""
        if not self.dependencies:
            return ("Aucun fichier de dépendances reconnu : seule la recherche de secrets a été faite. "
                    "Ce résultat ne prouve pas que le projet est sûr.")
        if not self.verified:
            return ("Aucune version exacte n'est indiquée : les failles n'ont pas pu être cherchées. "
                    "Ajoutez un fichier lock ou figez les versions avec ==.")
        return ""

    @property
    def score(self) -> int | None:
        if self.not_graded:
            return None
        penalty = 0.0
        p = min(CAPS["vuln"], sum(PENALTIES["vuln"].get(v.severity, 3) for v in self.vulnerabilities))
        penalty += p
        penalty += min(CAPS["secret"], sum(PENALTIES["secret"].get(s.severity, 5) for s in self.secrets))
        penalty += min(CAPS["outdated"], sum(PENALTIES["outdated"][o.level] for o in self.outdated))
        penalty += min(CAPS["unpinned"], PENALTIES["unpinned"] * len(self.unpinned))
        score = max(0, round(100 - penalty))
        # un constat critique empeche une tres bonne note
        if any(v.severity == "CRITIQUE" for v in self.vulnerabilities) or \
           any(s.severity == "CRITIQUE" for s in self.secrets):
            score = min(score, 55)
        return score

    @property
    def grade(self) -> str:
        s = self.score
        if s is None:
            return "?"
        return "A" if s >= 90 else "B" if s >= 75 else "C" if s >= 60 else "D" if s >= 40 else "F"

    @property
    def max_severity(self) -> str:
        order = ["CRITIQUE", "ELEVEE", "MOYENNE", "FAIBLE"]
        present = {v.severity for v in self.vulnerabilities} | {s.severity for s in self.secrets}
        return next((s for s in order if s in present), "AUCUNE")

    def recommendations(self) -> list[str]:
        recs = []
        crit = [v for v in self.vulnerabilities if v.severity in ("CRITIQUE", "ELEVEE")]
        if crit:
            # une seule cible par paquet : la version qui corrige TOUTES ses failles graves
            targets: dict[str, str] = {}
            for v in crit:
                if v.fixed_version and (v.package not in targets or is_newer(v.fixed_version, targets[v.package])):
                    targets[v.package] = v.fixed_version
            counts = {p: sum(1 for v in crit if v.package == p) for p in targets}
            ordered = sorted(targets, key=lambda p: -counts[p])
            pkgs = [f"{p} → {targets[p]} ({counts[p]} faille{'s' if counts[p] > 1 else ''})" for p in ordered[:8]]
            recs.append("Corriger en priorité les vulnérabilités critiques et élevées en mettant à jour : "
                        + (", ".join(pkgs) + "." if pkgs else "voir le tableau ci-dessous."))
        if self.secrets:
            recs.append("Révoquer immédiatement les secrets exposés, puis les retirer du code et de "
                        "l'historique Git (git filter-repo) ; les stocker dans un coffre ou des "
                        "variables d'environnement.")
        if self.unpinned:
            recs.append("Figer les versions des dépendances (==, fichiers lock) pour des "
                        "installations reproductibles et un audit fiable.")
        if any(o.level == "MAJEUR" for o in self.outdated):
            recs.append("Planifier la migration des bibliothèques en retard de version majeure : "
                        "elles ne reçoivent souvent plus de correctifs de sécurité.")
        recs.append("Intégrer Cyber Shield 253 dans la chaîne CI/CD (option --fail-on) pour "
                    "bloquer automatiquement les nouvelles vulnérabilités.")
        recs.append("Conserver le SBOM CycloneDX généré comme inventaire officiel des composants "
                    "(exigence croissante des référentiels de conformité).")
        return recs

    def to_dict(self) -> dict:
        return {
            "tool": {"name": "Cyber Shield 253 - Supply Chain Audit", "version": __version__},
            "project": self.project,
            "path": self.path,
            "started_at": self.started_at,
            "duration_s": self.duration_s,
            "score": self.score,
            "grade": self.grade,
            "not_graded": self.not_graded,
            "max_severity": self.max_severity,
            "checks": self.checks,
            "summary": {
                "dependencies": len(self.dependencies),
                "verified": self.verified,
                "vulnerabilities": self.count_by_severity(self.vulnerabilities),
                "secrets": len(self.secrets),
                "outdated": len(self.outdated),
                "unpinned": len(self.unpinned),
            },
            "vulnerabilities": [v.to_dict() for v in self.vulnerabilities],
            "secrets": [s.to_dict() for s in self.secrets],
            "outdated": [o.to_dict() for o in self.outdated],
            "dependencies": [d.to_dict() for d in self.dependencies],
            "recommendations": self.recommendations(),
            "errors": self.errors,
        }


def run_audit(project_dir: str | Path, options: AuditOptions | None = None,
              osv_client: OSVClient | None = None, registry_client: RegistryClient | None = None,
              progress=lambda msg: None) -> AuditResult:
    options = options or AuditOptions()
    root = Path(project_dir).resolve()
    t0 = time.time()
    result = AuditResult(project=root.name, path=str(root),
                         started_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

    progress("Inventaire des dépendances...")
    result.dependencies, errs = collect_dependencies(root)
    result.errors += errs
    result.checks["dependencies"] = True

    if options.check_vulns:
        progress(f"Recherche des vulnérabilités (OSV) pour {len(result.dependencies)} dépendances...")
        client = osv_client or OSVClient(use_cache=options.use_cache)
        result.vulnerabilities, errs = client.scan(result.dependencies)
        result.errors += errs
        result.checks["vulnerabilities"] = not any(e.startswith("Base OSV injoignable") for e in errs)

    if options.check_outdated:
        progress("Vérification des versions obsolètes...")
        client = registry_client or RegistryClient(use_cache=options.use_cache)
        result.outdated, errs = client.scan(result.dependencies)
        result.errors += errs
        result.checks["outdated"] = True

    if options.check_secrets:
        progress("Recherche de secrets dans le code...")
        result.secrets = scan_secrets(root)
        result.checks["secrets"] = True

    progress("Génération du SBOM CycloneDX...")
    result.sbom = build_sbom(result.project, result.dependencies, result.vulnerabilities)
    result.duration_s = round(time.time() - t0, 2)
    return result
