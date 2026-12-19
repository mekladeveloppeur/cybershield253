"""
Cyber Shield 253 - interface en ligne de commande

Exemples :
  cybershield scan ./mon-projet
  cybershield scan ./mon-projet -o rapports --format html,sbom
  cybershield scan . --fail-on elevee        # pour la CI/CD : code retour 1 si constat >= elevee
"""

from __future__ import annotations

import argparse
import sys

from cybershield import __version__
from cybershield.supply_chain.audit import AuditOptions, run_audit
from cybershield.supply_chain.report import write_reports

BANNER = r"""
  ____      _                 ____  _     _      _     _   ____  ____ _____
 / ___|   _| |__   ___ _ __  / ___|| |__ (_) ___| | __| | |___ \| ___|___ /
| |  | | | | '_ \ / _ \ '__| \___ \| '_ \| |/ _ \ |/ _` |   __) |___ \ |_ \
| |__| |_| | |_) |  __/ |     ___) | | | | |  __/ | (_| |  / __/ ___) |__) |
 \____\__, |_.__/ \___|_|    |____/|_| |_|_|\___|_|\__,_| |_____|____/____/
      |___/            Supply Chain Audit  -  Djibouti
"""

FAIL_LEVELS = {"critique": 4, "elevee": 3, "moyenne": 2, "faible": 1}
SEV_RANK = {"CRITIQUE": 4, "ELEVEE": 3, "MOYENNE": 2, "FAIBLE": 1, "INCONNUE": 0}
COLORS = {"CRITIQUE": "\033[1;31m", "ELEVEE": "\033[31m", "MOYENNE": "\033[33m",
          "FAIBLE": "\033[34m", "INCONNUE": "\033[90m"}
GRADE_COLORS = {"A": "\033[1;32m", "B": "\033[32m", "C": "\033[33m", "D": "\033[31m", "F": "\033[1;31m"}
RESET = "\033[0m"
LABELS = {"CRITIQUE": "CRITIQUE", "ELEVEE": "ÉLEVÉE", "MOYENNE": "MOYENNE", "FAIBLE": "FAIBLE", "INCONNUE": "INCONNUE"}


def color(text: str, code: str, enabled: bool) -> str:
    return f"{code}{text}{RESET}" if enabled else text


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="cybershield",
                                     description="Cyber Shield 253 - audit de securite de la supply chain logicielle")
    parser.add_argument("--version", action="version", version=f"Cyber Shield 253 {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Auditer un projet (dependances, CVE, secrets, SBOM)")
    scan.add_argument("path", nargs="?", default=".", help="dossier du projet a auditer (defaut : .)")
    scan.add_argument("-o", "--output", default="cybershield-rapports", help="dossier des rapports")
    scan.add_argument("--format", default="html,json,csv,sbom",
                      help="formats separes par des virgules : html,json,csv,sbom")
    scan.add_argument("--no-vulns", action="store_true", help="ne pas interroger la base OSV")
    scan.add_argument("--no-outdated", action="store_true", help="ne pas verifier les versions obsoletes")
    scan.add_argument("--no-secrets", action="store_true", help="ne pas chercher de secrets")
    scan.add_argument("--offline", action="store_true", help="aucun acces reseau (inventaire, secrets, SBOM)")
    scan.add_argument("--no-cache", action="store_true", help="ignorer le cache local")
    scan.add_argument("--fail-on", choices=list(FAIL_LEVELS), help="code retour 1 si un constat atteint ce niveau")
    scan.add_argument("--no-color", action="store_true", help="sortie sans couleurs")
    scan.add_argument("-q", "--quiet", action="store_true", help="sortie minimale")
    return parser


def cmd_scan(args) -> int:
    use_color = sys.stdout.isatty() and not args.no_color
    log = (lambda m: None) if args.quiet else (lambda m: print(color("[*] ", "\033[36m", use_color) + m))
    if not args.quiet:
        print(color(BANNER, "\033[34m", use_color))

    options = AuditOptions(
        check_vulns=not (args.no_vulns or args.offline),
        check_outdated=not (args.no_outdated or args.offline),
        check_secrets=not args.no_secrets,
        use_cache=not args.no_cache,
    )
    try:
        result = run_audit(args.path, options, progress=log)
    except NotADirectoryError as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        return 2

    formats = [f.strip() for f in args.format.split(",") if f.strip()]
    written = write_reports(result, args.output, formats)

    if not args.quiet:
        print()
        for v in result.vulnerabilities[:15]:
            fix = f" -> corrigé en {v.fixed_version}" if v.fixed_version else ""
            print(f"  {color(f'{LABELS[v.severity]:9}', COLORS[v.severity], use_color)} {v.id:22} "
                  f"{v.package}@{v.version}{fix}")
        if len(result.vulnerabilities) > 15:
            print(f"  ... et {len(result.vulnerabilities) - 15} autre(s), voir le rapport HTML")
        for s in result.secrets[:10]:
            print(f"  {color(f'{LABELS[s.severity]:9}', COLORS[s.severity], use_color)} SECRET  "
                  f"{s.name} - {s.file}:{s.line}")
        for e in result.errors:
            if e.startswith("Base OSV injoignable"):
                print(color(f"  [!] {e}", "\033[33m", use_color))

    sev = result.count_by_severity(result.vulnerabilities)
    print()
    print(f"  Note : {color(result.grade, GRADE_COLORS[result.grade], use_color)}  "
          f"({result.score}/100)   dépendances : {len(result.dependencies)}   "
          f"vulnérabilités : {len(result.vulnerabilities)} "
          f"(C:{sev['CRITIQUE']} É:{sev['ELEVEE']} M:{sev['MOYENNE']} F:{sev['FAIBLE']})   "
          f"secrets : {len(result.secrets)}   obsolètes : {len(result.outdated)}")
    for kind, path in written.items():
        print(f"  Rapport {kind.upper():5} : {path}")

    if args.fail_on:
        threshold = FAIL_LEVELS[args.fail_on]
        worst = max([SEV_RANK[v.severity] for v in result.vulnerabilities] +
                    [SEV_RANK[s.severity] for s in result.secrets] + [0])
        if worst >= threshold:
            print(color(f"\n  Échec : constat de niveau >= {args.fail_on}", "\033[1;31m", use_color))
            return 1
    return 0


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "scan":
        return cmd_scan(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
