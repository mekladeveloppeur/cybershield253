"""
Cyber Shield 253 - Module Donnees de carte
Fichier : databases.py

Recherche de donnees de carte dans une base active : PostgreSQL, MySQL, MariaDB, SQLite.
La connexion est ouverte en LECTURE SEULE et seules les premieres lignes de chaque table sont lues.
Pilotes facultatifs :  pip install -e ".[bases]"
"""

from __future__ import annotations

import sqlite3
import ssl
from collections import defaultdict
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, unquote, urlsplit

from .detector import detect_cell
from .scanner import SEV_ORDER, CardScanResult, make_finding

DEFAULT_ROWS = 10_000
TIMEOUT_S = 30
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
INSTALL = 'pilote absent, depuis le dossier du projet : pip install -e ".[bases]"'
SKIP_TYPES = ("bytea", "blob", "binary", "date", "time", "bool", "geometry", "bit")


class DatabaseError(Exception):
    """Erreur affichable a l'utilisateur, sans mot de passe."""


def _q(name: str, mark: str) -> str:
    return mark + name.replace(mark, mark * 2) + mark


class _Postgres:
    label = "postgresql"

    def __init__(self, url, password, ca):
        try:
            import psycopg
        except ImportError:
            raise DatabaseError(INSTALL) from None
        host = url.hostname or "localhost"
        tls = {"sslmode": "verify-full", "sslrootcert": ca} if ca else \
              {"sslmode": "prefer" if host in LOCAL_HOSTS else "require"}
        self.conn = psycopg.connect(host=host, port=url.port or 5432, user=unquote(url.username or ""),
                                    password=password, dbname=unquote(url.path.lstrip("/")), connect_timeout=10,
                                    application_name="cybershield", **tls)
        self.conn.read_only = True
        self.conn.execute(f"SET statement_timeout = {TIMEOUT_S * 1000}")

    def columns(self):
        return self.conn.execute(
            "SELECT c.table_schema, c.table_name, c.column_name, c.data_type FROM information_schema.columns c "
            "JOIN information_schema.tables t USING (table_schema, table_name) "
            "WHERE t.table_type = 'BASE TABLE' AND c.table_schema NOT IN ('pg_catalog', 'information_schema') "
            "ORDER BY 1, 2, c.ordinal_position").fetchall()

    def rows(self, schema, table, columns, limit):
        names = ", ".join(_q(c, '"') for c in columns)
        with self.conn.transaction(), self.conn.cursor(name="cybershield") as cur:
            cur.itersize = 500
            cur.execute(f"SELECT {names} FROM {_q(schema, chr(34))}.{_q(table, chr(34))} LIMIT {int(limit)}")
            yield from cur


class _MySQL:
    label = "mysql"

    def __init__(self, url, password, ca):
        try:
            import pymysql
            from pymysql.cursors import SSCursor
        except ImportError:
            raise DatabaseError(INSTALL) from None
        host, context = url.hostname or "localhost", None
        if ca:
            context = ssl.create_default_context(cafile=ca)
        elif host not in LOCAL_HOSTS:   # chiffre, mais sans verifier l'identite du serveur (voir --ca)
            context = ssl.create_default_context()
            context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        self.stream = SSCursor
        self.conn = pymysql.connect(host=host, port=url.port or 3306, user=unquote(url.username or ""),
                                    password=password or "", database=unquote(url.path.lstrip("/")), ssl=context,
                                    connect_timeout=10, read_timeout=TIMEOUT_S, charset="utf8mb4")
        with self.conn.cursor() as cur:
            cur.execute("SET SESSION TRANSACTION READ ONLY")

    def columns(self):
        with self.conn.cursor() as cur:
            cur.execute("SELECT c.table_schema, c.table_name, c.column_name, c.data_type "
                        "FROM information_schema.columns c JOIN information_schema.tables t "
                        "ON t.table_schema = c.table_schema AND t.table_name = c.table_name "
                        "WHERE t.table_type = 'BASE TABLE' AND c.table_schema = DATABASE() "
                        "ORDER BY c.table_name, c.ordinal_position")
            return cur.fetchall()

    def rows(self, schema, table, columns, limit):
        names = ", ".join(_q(c, "`") for c in columns)
        with self.conn.cursor(self.stream) as cur:
            cur.execute(f"SELECT {names} FROM {_q(schema, '`')}.{_q(table, '`')} LIMIT {int(limit)}")
            yield from cur


class _SQLite:
    label = "sqlite"

    def __init__(self, url, password, ca):
        path = Path(unquote(url.path[1:] if url.path.startswith("//") else url.path.lstrip("/")))
        if not path.is_file():
            raise DatabaseError(f"base introuvable : {path}")
        self.conn = sqlite3.connect(f"file:{quote(str(path.resolve()))}?mode=ro", uri=True)
        self.conn.text_factory = lambda raw: raw.decode("utf-8", "replace")

    def columns(self):
        tables = self.conn.execute("SELECT name FROM sqlite_master WHERE type = 'table' "
                                   "AND name NOT LIKE 'sqlite!_%' ESCAPE '!'").fetchall()
        return [("main", t, c[1], c[2] or "") for (t,) in tables
                for c in self.conn.execute(f"PRAGMA table_info({_q(t, chr(34))})")]

    def rows(self, schema, table, columns, limit):
        names = ", ".join(_q(c, '"') for c in columns)
        yield from self.conn.execute(f"SELECT {names} FROM {_q(table, chr(34))} LIMIT {int(limit)}")


DRIVERS = {"postgresql": _Postgres, "postgres": _Postgres, "mysql": _MySQL, "mariadb": _MySQL, "sqlite": _SQLite}


def parse_url(address: str):
    url = urlsplit(address)
    if url.scheme not in DRIVERS:
        raise DatabaseError("adresse attendue : postgresql://utilisateur@serveur/base, "
                            "mysql://utilisateur@serveur/base ou sqlite:///chemin/fichier.db")
    if url.password is not None:
        raise DatabaseError("ne mettez pas le mot de passe dans l'adresse : il resterait dans l'historique. "
                            "Utilisez la variable CYBERSHIELD_DB_PASSWORD ou laissez l'outil le demander.")
    if url.scheme != "sqlite" and not url.path.strip("/"):
        raise DatabaseError("le nom de la base manque à la fin de l'adresse")
    return url


def scan_database(address: str, password: str | None = None, max_rows: int = DEFAULT_ROWS,
                  ca: str | None = None, progress=lambda message: None) -> CardScanResult:
    url = parse_url(address)
    try:
        driver = DRIVERS[url.scheme](url, password, ca)
    except DatabaseError:
        raise
    except Exception as exc:   # le type suffit : le message d'un pilote peut contenir des details de connexion
        raise DatabaseError(f"connexion impossible ({type(exc).__name__}) : vérifier l'adresse, le compte, "
                            "le mot de passe et le chiffrement TLS") from None

    where = url.path if url.scheme == "sqlite" else f"{url.hostname}{url.path}"
    result = CardScanResult(f"{driver.label}://{where}", datetime.now(timezone.utc).isoformat(timespec="seconds"))
    cards: set[str] = set()
    with closing(driver.conn):
        try:
            tables: dict[tuple, list[str]] = defaultdict(list)
            for schema, table, column, kind in driver.columns():
                if not any(word in str(kind).lower() for word in SKIP_TYPES):
                    tables[(schema, table)].append(column)
        except Exception as exc:
            raise DatabaseError(f"lecture du schéma impossible ({type(exc).__name__})") from None
        for (schema, table), columns in tables.items():
            name = table if schema in ("main", url.path.strip("/")) else f"{schema}.{table}"
            progress(f"Lecture de {name}")
            _scan_table(driver, schema, table, name, columns, max_rows, result, cards)
    result.unique_cards = len(cards)
    result.findings.sort(key=lambda f: (SEV_ORDER[f.severity], f.file))
    return result


def _scan_table(driver, schema, table, name, columns, max_rows, result, cards) -> None:
    groups: dict[tuple, list] = {}   # (colonne, type) -> [premier constat, nombre, uniquement des tests ?]
    read = 0
    try:
        for row in driver.rows(schema, table, columns, max_rows + 1):
            if read == max_rows:
                result.skipped.append((name, f"échantillon : {max_rows} premières lignes seulement"))
                break
            read += 1
            for column, value in zip(columns, row):
                for hit in detect_cell(column, value):
                    if hit.pan:
                        cards.add(hit.pan)
                    group = groups.setdefault((column, hit.kind), [hit, 0, True])
                    if SEV_ORDER[hit.severity] < SEV_ORDER[group[0].severity]:
                        group[0] = hit
                    group[1] += 1
                    group[2] = group[2] and hit.test_card
        result.files_scanned += 1
    except Exception as exc:
        result.skipped.append((name, f"lecture incomplète ({type(exc).__name__})"))
    result.lines_scanned += read
    for (column, _kind), (hit, count, only_tests) in groups.items():
        finding = make_finding(hit, f"{name}.{column}", 0, f"{count} sur {read} lignes lues", count)
        finding.test_card = only_tests
        if only_tests is False:
            finding.brand = ""
        result.findings.append(finding)
