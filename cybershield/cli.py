"""
Cyber Shield 253 - interface en ligne de commande

Exemples :
  cybershield scan ./mon-projet
  cybershield scan ./mon-projet -o rapports --format html,sbom
  cybershield scan . --fail-on elevee        # pour la CI/CD : code retour 1 si constat >= elevee
  cybershield cartes /var/log/mon-appli      # numeros de carte et CVV oublies
  cybershield cartes-base postgresql://audit@serveur/boutique
  cybershield console
  cybershield imprimantes 192.168.1.0/24 --accord "Nom, fonction"
  cybershield surveiller-base /var/log/mysql/slow.log --etat /var/lib/cybershield/etat.json
"""

from __future__ import annotations

import argparse
import getpass
import os
import sys

from cybershield import __version__
from cybershield.card_data import db_watch
from cybershield.card_data.databases import DEFAULT_ROWS, DatabaseError, parse_url, scan_database
from cybershield.card_data.report import append_events, write_reports as write_card_reports
from cybershield.card_data.scanner import DEFAULT_MAX_MB, scan_cards
from cybershield.printers.demo import fake_printer
from cybershield.printers.report import write_reports as write_printer_reports
from cybershield.printers.scanner import scan_printers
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
GRADE_COLORS = {"?": "\033[1m", "A": "\033[1;32m", "B": "\033[32m", "C": "\033[33m", "D": "\033[31m", "F": "\033[1;31m"}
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

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--evenements", metavar="FICHIER", help="ajouter des evenements JSON pour Wazuh")
    common.add_argument("--no-color", action="store_true", help="sortie sans couleurs")
    common.add_argument("-q", "--quiet", action="store_true", help="sortie minimale")
    reports = argparse.ArgumentParser(add_help=False)
    reports.add_argument("-o", "--output", default="cybershield-rapports", help="dossier des rapports")
    reports.add_argument("--format", default="html,json,csv", help="formats separes par des virgules : html,json,csv")
    reports.add_argument("--fail-on", choices=["critique", "elevee", "moyenne"],
                         help="code retour 1 si un constat atteint ce niveau")

    cards = sub.add_parser("cartes", parents=[common, reports],
                           help="Chercher des donnees de carte dans des fichiers, journaux, PDF et Excel")
    cards.add_argument("path", nargs="?", default=".", help="fichier ou dossier a analyser (defaut : .)")
    cards.add_argument("--copie-masquee", metavar="DOSSIER",
                       help="ecrire des copies sans donnees de carte (les originaux ne changent pas)")
    cards.add_argument("--taille-max", type=int, default=DEFAULT_MAX_MB, metavar="MO",
                       help=f"taille maximale par fichier en Mo (defaut : {DEFAULT_MAX_MB})")

    base = sub.add_parser("cartes-base", parents=[common, reports],
                          help="Chercher des donnees de carte dans une base active, en lecture seule")
    base.add_argument("adresse", help="postgresql://compte@serveur/base, mysql://... ou sqlite:///chemin.db ; "
                                      "mot de passe : variable CYBERSHIELD_DB_PASSWORD ou question")
    base.add_argument("--lignes", type=int, default=DEFAULT_ROWS,
                      help=f"nombre maximal de lignes lues par table (defaut : {DEFAULT_ROWS})")
    base.add_argument("--ca", metavar="FICHIER", help="certificat d'autorite pour verifier l'identite du serveur")

    look = sub.add_parser("surveiller-base", parents=[common],
                          help="Reperer lectures massives et exports dans le journal d'une base")
    look.add_argument("journal", help="slow log MySQL/MariaDB ou journal PostgreSQL avec pgaudit")
    look.add_argument("--type", choices=["auto", "mysql", "postgresql"], default="auto")
    look.add_argument("--tables", default=db_watch.DEFAULT_TABLES,
                      help=f"mots presents dans les noms des tables sensibles, * pour toutes "
                           f"(defaut : {db_watch.DEFAULT_TABLES})")
    look.add_argument("--seuil", type=int, default=db_watch.DEFAULT_ROWS,
                      help=f"nombre de lignes qui declenche l'alerte (defaut : {db_watch.DEFAULT_ROWS})")
    look.add_argument("--nuit", default=db_watch.DEFAULT_NIGHT, help=f"defaut : {db_watch.DEFAULT_NIGHT}")
    look.add_argument("--fuseau", default=db_watch.DEFAULT_ZONE, help=f"defaut : {db_watch.DEFAULT_ZONE}")
    look.add_argument("--autoriser", action="append", default=[], metavar="COMPTE@MACHINE=HH:MM-HH:MM",
                      help="sauvegarde prevue, a ne pas signaler (option repetable)")
    look.add_argument("--etat", metavar="FICHIER", help="retenir la position pour ne lire que la suite du journal")
    look.add_argument("--fail-on", choices=["critique", "elevee"], help="code retour 1 si une alerte atteint ce niveau")

    sub.add_parser("console", help="Menu interactif : domaine, adresse IP, lien, mot de passe, fichier, imprimantes, Bouclier Rançon")
    prints = sub.add_parser("imprimantes", help="Trouver les imprimantes d'un reseau prive et noter leur configuration (lecture seule)")
    prints.add_argument("cibles", nargs="*", help="adresses privees : 192.168.1.50 ou 192.168.1.0/24 (256 au maximum)")
    prints.add_argument("--accord", default="", metavar="NOM", help="personne qui autorise le controle, ecrite dans le rapport (obligatoire)")
    prints.add_argument("--mot-de-passe-change", action="store_true", help="vous avez verifie que les mots de passe d'usine ont ete changes")
    prints.add_argument("--demo", action="store_true", help="essayer avec une fausse imprimante sur cet ordinateur")
    prints.add_argument("--delai", type=float, default=1.5, metavar="SECONDES", help="attente maximale par service (defaut : 1.5)")
    prints.add_argument("-o", "--output", default="cybershield-rapports", help="dossier des rapports")
    prints.add_argument("--format", default="html,json,csv", help="formats separes par des virgules : html,json,csv")
    prints.add_argument("--no-color", action="store_true", help="sortie sans couleurs")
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
          f"({'non attribuée' if result.not_graded else f'{result.score}/100'})   dépendances : {len(result.dependencies)}   "
          f"vulnérabilités : {len(result.vulnerabilities)} "
          f"(C:{sev['CRITIQUE']} É:{sev['ELEVEE']} M:{sev['MOYENNE']} F:{sev['FAIBLE']})   "
          f"secrets : {len(result.secrets)}   obsolètes : {len(result.outdated)}")
    if result.not_graded:
        print(color(f"  [!] {result.not_graded}", "\033[33m", use_color))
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


def card_formats(args) -> list[str]:
    formats = [f.strip() for f in args.format.split(",") if f.strip()]
    unknown = sorted(set(formats) - {"html", "json", "csv"})
    if unknown:
        raise ValueError(f"format inconnu : {', '.join(unknown)}")
    return formats


def show_cards(args, result, formats, unit="Fichiers analysés") -> int:
    use_color = sys.stdout.isatty() and not args.no_color
    written = write_card_reports(result, args.output, formats)
    events = append_events(result, args.evenements) if args.evenements else 0
    if not args.quiet:
        for f in result.findings[:20]:
            test = "  (numéro de test)" if f.test_card else ""
            print(f"  {color(f'{LABELS[f.severity]:9}', COLORS[f.severity], use_color)} {f.name:34} "
                  f"{f.masked:19} {f.place}{test}")
        if len(result.findings) > 20:
            print(f"  ... et {len(result.findings) - 20} autre(s), voir le rapport")
        for name, reason in result.skipped[:10]:
            print(color(f"  [!] {name} : {reason}", "\033[33m", use_color))
    kinds = result.count("kind")
    print(f"\n  {unit} : {result.files_scanned}   ignorés ou incomplets : {len(result.skipped)}   "
          f"cartes différentes : {result.unique_cards}   numéros : {kinds['PAN'] + kinds['PISTE']}   "
          f"CVV : {kinds['CVV']}")
    for kind, path in written.items():
        print(f"  Rapport {kind.upper():5} : {path}")
    if result.redacted_dir:
        print(f"  Copies masquées : {result.redacted_dir}")
    if args.evenements:
        print(f"  Événements ajoutés pour Wazuh : {events}")
    if args.fail_on and any(SEV_RANK[f.severity] >= FAIL_LEVELS[args.fail_on] for f in result.findings):
        print(color(f"\n  Échec : constat de niveau >= {args.fail_on}", "\033[1;31m", use_color))
        return 1
    return 0


def cmd_cards(args) -> int:
    try:
        if args.taille_max < 1:
            raise ValueError("--taille-max doit valoir au moins 1")
        formats = card_formats(args)
        result = scan_cards(args.path, args.copie_masquee, args.taille_max,
                            exclude=[args.output] + ([args.evenements] if args.evenements else []))
        return show_cards(args, result, formats)
    except (OSError, ValueError) as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        return 2


def cmd_cards_db(args) -> int:
    try:
        if args.lignes < 1:
            raise ValueError("--lignes doit valoir au moins 1")
        formats, url = card_formats(args), parse_url(args.adresse)
        password = os.environ.get("CYBERSHIELD_DB_PASSWORD")
        if password is None and url.scheme != "sqlite" and sys.stdin.isatty():
            password = getpass.getpass("Mot de passe de la base : ")
        if url.scheme != "sqlite" and url.hostname not in (None, "localhost", "127.0.0.1", "::1") and not args.ca:
            print("  [!] Connexion chiffrée, mais identité du serveur non vérifiée : utiliser --ca", file=sys.stderr)
        result = scan_database(args.adresse, password, args.lignes, args.ca)
        return show_cards(args, result, formats, "Tables analysées")
    except (DatabaseError, OSError, ValueError) as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        return 2


def cmd_watch_db(args) -> int:
    use_color = sys.stdout.isatty() and not args.no_color
    try:
        if args.seuil < 1:
            raise ValueError("--seuil doit valoir au moins 1")
        result, state = db_watch.watch_log(args.journal, args.type, args.fuseau, args.etat, tables=args.tables,
                                           max_rows=args.seuil, night=args.nuit, allowed=args.autoriser)
        if args.evenements:
            db_watch.append_alerts(result, args.evenements)
        if args.etat:   # apres l'ecriture des evenements, pour ne perdre aucune alerte
            db_watch.save_state(db_watch.Path(args.etat), state)
    except (OSError, ValueError) as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        return 2
    if not args.quiet:
        for a in result.alerts[:50]:
            rows = f"{a.rows} lignes" if a.rows else "nombre de lignes inconnu"
            print(f"  {color(f'{LABELS[a.severity]:9}', COLORS[a.severity], use_color)} "
                  f"{a.when:%d/%m %H:%M}{' (nuit)' if a.night else '':7} {db_watch.LABELS[a.kind]} : {rows}, "
                  f"{a.user}@{a.client}, {a.database}.{','.join(a.tables)}")
    print(f"\n  Requêtes lues : {result.queries}   alertes : {len(result.alerts)}   "
          f"sauvegardes autorisées : {result.allowed}")
    if not result.queries and not args.etat:
        print("  [!] Aucune requête reconnue : vérifier la configuration du journal (voir docs/surveillance-base.md)")
    if result.without_rows:
        print(f"  [!] {result.without_rows} lecture(s) sans nombre de lignes : activer pgaudit.log_rows")
    if args.fail_on and any(SEV_RANK[a.severity] >= FAIL_LEVELS[args.fail_on] for a in result.alerts):
        return 1
    return 0


def cmd_printers(args) -> int:
    use_color = sys.stdout.isatty() and not args.no_color
    try:
        formats = card_formats(args)
        if not 0.2 <= args.delai <= 10:
            raise ValueError("--delai doit être entre 0.2 et 10")
        if args.demo:
            with fake_printer() as ports:
                result = scan_printers(["127.0.0.1"], "démonstration, imprimante fictive", ports, args.delai)
        elif not args.cibles:
            raise ValueError("donnez une adresse, par exemple 192.168.1.0/24, ou utilisez --demo")
        else:
            print("  Contrôle en lecture seule, sans essayer de mot de passe ni imprimer...")
            result = scan_printers(args.cibles, args.accord, None, args.delai, args.mot_de_passe_change)
        written = write_printer_reports(result, args.output, formats)
    except (OSError, ValueError) as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        return 2
    for p in result.printers:
        print(f"\n  {color(p.grade, GRADE_COLORS[p.grade], use_color)}  {p.host:15} {p.model}")
        for f in p.findings:
            print(f"     {color(f'{LABELS[f.severity]:9}', COLORS[f.severity], use_color)} {f.title}")
        for a in p.advisories:
            print(f"     À VÉRIFIER {a[2]}")
    print(f"\n  Adresses contrôlées : {result.hosts}   imprimantes : {len(result.printers)}")
    for kind, path in written.items():
        print(f"  Rapport {kind.upper():5} : {path}")
    return 0


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "scan":
        return cmd_scan(args)
    if args.command == "cartes":
        return cmd_cards(args)
    if args.command == "cartes-base":
        return cmd_cards_db(args)
    if args.command == "surveiller-base":
        return cmd_watch_db(args)
    if args.command == "console":
        from cybershield.console.programme import main as console
        return console([])
    if args.command == "imprimantes":
        return cmd_printers(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
