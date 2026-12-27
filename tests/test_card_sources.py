"""Tests : PDF, Excel, bases actives et surveillance des journaux de base."""

import json
import os
import re
import shutil
import sqlite3
import subprocess
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest

from cybershield.card_data import db_watch
from cybershield.card_data.databases import DatabaseError, parse_url, scan_database
from cybershield.card_data.db_watch import Hours, Query, clean_sql, sensitive_tables, watch, watch_log
from cybershield.card_data.detector import CVV, PAN, detect_cell, is_cvv_column
from cybershield.card_data.scanner import scan_cards
from cybershield.cli import main

ROOT = Path(__file__).resolve().parent.parent
LOGS = ROOT / "examples" / "journaux-base-demo"
VISA, AMEX = "4111111111111111", "378282246310005"
ZONE = ZoneInfo("Africa/Djibouti")


# ------------------------------------------------------- cellules et documents

@pytest.mark.parametrize("name,expected", [("cvv", True), ("card_cvv", True), ("CVV2", True), ("cvv_code", True),
                                           ("Code de sécurité", True), ("discvvx", False), ("ville", False)])
def test_cvv_column(name, expected):
    assert is_cvv_column(name) is expected


def test_cells():
    assert [h.kind for h in detect_cell("cvv", 7)] == [CVV]          # 007 enregistre comme nombre
    assert detect_cell("montant", 123) == [] and detect_cell("cvv", None) == [] and detect_cell("cvv", True) == []
    assert detect_cell("numero_carte", VISA)[0].severity == "ELEVEE"
    assert detect_cell("reference", float(AMEX))[0].kind == PAN
    assert detect_cell("note", f"{VISA} cybershield:ignore")         # une donnee ne peut pas se cacher elle-meme
    rounded = detect_cell("numero_carte", 4111111111111110)[0]
    assert rounded.severity == "MOYENNE" and rounded.masked == "411111******111?"


def test_excel(tmp_path):
    openpyxl = pytest.importorskip("openpyxl")
    book = openpyxl.Workbook()
    book.active.title = "Clients"
    for row in (["client", "numero_carte", "cvv"], ["A", VISA, "123"], ["B", int(AMEX), 45], ["C", "411111******1111", None]):
        book.active.append(row)
    book.create_sheet("Notes").append(["rien", "ici"])
    book.save(tmp_path / "clients.xlsx")
    result = scan_cards(tmp_path)
    assert [(f.kind, f.where) for f in result.findings] == [
        (CVV, "Clients!C2"), (CVV, "Clients!C3"), (PAN, "Clients!B2"), (PAN, "Clients!B3")]


def test_pdf(tmp_path):
    fpdf, pypdf = pytest.importorskip("fpdf"), pytest.importorskip("pypdf")
    pdf = fpdf.FPDF()
    pdf.set_font("Helvetica", size=12)
    for text in ("Page sans donnee", f"Carte {VISA}  CVV: 123", None):
        pdf.add_page()
        if text:
            pdf.cell(text=text)
    pdf.output(str(tmp_path / "recu.pdf"))
    result = scan_cards(tmp_path, tmp_path / "copie")
    assert {(f.kind, f.where) for f in result.findings} == {(PAN, "page 2"), (CVV, "page 2")}
    reasons = " ".join(why for _, why in result.skipped)
    assert "1 page(s) sans texte" in reasons and "pas de copie masquée" in reasons
    assert not (tmp_path / "copie" / "recu.pdf").exists()

    writer = pypdf.PdfWriter(clone_from=tmp_path / "recu.pdf")
    writer.encrypt("secret")
    writer.write(tmp_path / "recu.pdf")
    assert scan_cards(tmp_path).skipped == [("recu.pdf", "PDF protégé par un mot de passe")]


def test_broken_documents_never_crash(tmp_path):
    for name in ("a.pdf", "b.xlsx", "c.xls"):
        (tmp_path / name).write_bytes(b"pas un document" * 50)
    result = scan_cards(tmp_path)
    assert result.files_scanned == 0 and len(result.skipped) == 3 and not result.findings


# --------------------------------------------------------------- bases actives

def test_sqlite(tmp_path, capsys):
    path = tmp_path / "boutique.db"
    base = sqlite3.connect(path)
    base.execute('CREATE TABLE "clients ""vip""" (id INTEGER, numero_carte TEXT, card_cvv INTEGER, ville TEXT)')
    base.executemany('INSERT INTO "clients ""vip""" VALUES (?,?,?,?)',
                     [(1, VISA, 123, "Obock"), (2, "411111******1111", None, "123"), (3, AMEX, 7, "Tadjourah")])
    base.commit()
    base.close()
    before = path.read_bytes()
    result = scan_database(f"sqlite:///{path}")
    assert [(f.kind, f.file, f.count) for f in result.findings] == [
        (CVV, 'clients "vip".card_cvv', 2), (PAN, 'clients "vip".numero_carte', 2)]
    assert result.unique_cards == 2 and path.read_bytes() == before
    assert "échantillon" in scan_database(f"sqlite:///{path}", max_rows=1).skipped[0][1]
    assert main(["cartes-base", f"sqlite:///{path}", "-o", str(tmp_path / "r"), "--fail-on", "critique"]) == 1
    output = capsys.readouterr().out + "".join(p.read_text(encoding="utf-8") for p in (tmp_path / "r").iterdir())
    assert VISA not in output and AMEX not in output


@pytest.mark.parametrize("url", ["mysql://web:secret@h/b", "oracle://h/b", "postgresql://web@h", "sqlite:///absent.db"])
def test_bad_addresses(url):
    with pytest.raises(DatabaseError) as error:
        scan_database(url)
    assert "secret@" not in str(error.value)


@pytest.mark.parametrize("variable", ["CYBERSHIELD_TEST_MYSQL", "CYBERSHIELD_TEST_PG"])
def test_real_server(variable):
    """Facultatif : base avec une table cartes(numero, cvv), compte dans l'adresse, mot de passe a part."""
    if variable not in os.environ:
        pytest.skip(f"{variable} non defini")
    url, password = os.environ[variable], os.environ["CYBERSHIELD_DB_PASSWORD"]
    result = scan_database(url, password)
    assert {f.kind for f in result.findings if "cartes." in f.file} == {PAN, CVV}
    from cybershield.card_data.databases import DRIVERS
    driver = DRIVERS[parse_url(url).scheme](parse_url(url), password, None)
    with pytest.raises(Exception, match="(?i)read.only"):
        driver.conn.cursor().execute("DELETE FROM cartes")
    driver.conn.close()


# ----------------------------------------------------- surveillance des bases

def query(sql="select * from cartes", rows=5000, hour=10, minute=0, user="web", client="10.0.0.9", app=""):
    return Query(datetime(2026, 12, 27, hour, minute, tzinfo=ZONE), user, client, "boutique", app, sql, rows)


def test_real_mariadb_log():
    """Journal produit par un vrai MariaDB 10.11."""
    result, _ = watch_log(LOGS / "mariadb-slow.log")
    assert [(a.kind, a.rows) for a in result.alerts] == [
        ("LECTURE_MASSIVE", 5000), ("LECTURE_FRACTIONNEE", 1201), ("EXPORT", 5000)]
    assert all(a.severity == "CRITIQUE" and a.night and a.when.hour == 2 for a in result.alerts)
    assert all(a.tables == ["cartes"] and a.client == "127.0.0.1" for a in result.alerts)


def test_real_postgresql_log():
    """Journal produit par un vrai PostgreSQL 16 avec pgaudit."""
    result, _ = watch_log(LOGS / "postgresql-pgaudit.log")
    assert [(a.kind, a.tables) for a in result.alerts] == [("LECTURE_MASSIVE", ["cartes"]), ("EXPORT", ["cartes"])]
    assert result.alerts[0].when.hour == 2      # journal en UTC, converti a l'heure de Djibouti


def test_day_and_night():
    assert watch([query(hour=10)], ZONE).alerts[0].severity == "ELEVEE"
    assert watch([query(hour=23)], ZONE).alerts[0].severity == "CRITIQUE"
    hours = Hours.parse("20:00-06:00")
    assert [hours.contains(query(hour=h).when) for h in (19, 20, 0, 5, 6)] == [False, True, True, True, False]


def test_normal_activity_is_silent():
    queries = [query(rows=1, minute=m) for m in range(60)] + [query("select * from produits", 90000),
                                                              query("select 'from cartes' from produits", 90000)]
    assert watch(queries, ZONE).alerts == []


def test_slow_reads_outside_window_are_silent():
    assert watch([query(rows=600, minute=0), query(rows=600, minute=30)], ZONE).alerts == []
    assert watch([query(rows=600, minute=0), query(rows=600, minute=9)], ZONE).alerts[0].kind == "LECTURE_FRACTIONNEE"


@pytest.mark.parametrize("sql,app", [
    ("SELECT /*!40001 SQL_NO_CACHE */ `id` FROM `cartes`", ""), ("COPY public.cartes (id) TO stdout;", ""),
    ("copy (select * from cartes) to program 'curl x'", ""), ("select * from cartes into outfile '/tmp/x'", ""),
    ('select 1 from "public"."cartes"', "pg_dump")])
def test_exports(sql, app):
    assert watch([query(sql, 1, app=app)], ZONE).alerts[0].kind == "EXPORT"


def test_import_is_not_an_export():
    assert watch([query("COPY cartes FROM stdin", -1)], ZONE).alerts == []


def test_planned_backup_needs_account_machine_and_time():
    rule = ["sauvegarde@10.0.0.5=01:00-03:00"]
    good = dict(user="sauvegarde", client="10.0.0.5", hour=2)
    assert watch([query(**good)], ZONE, allowed=rule).allowed == 1
    for change in ({"user": "web"}, {"client": "10.0.0.66"}, {"hour": 4}):
        assert len(watch([query(**{**good, **change})], ZONE, allowed=rule).alerts) == 1


def test_query_text_never_leaks_values():
    for mysql in (True, False):
        text = clean_sql(f"select * from cartes where n='{VISA}' or n={VISA} or c='l''ami", mysql)
        assert not re.search(r"\d", text) and "ami" not in text


def test_table_names():
    words = ["carte"]
    assert sensitive_tables("select * from `boutique`.`cartes` c join Cartes_2 on 1", words) == ["cartes", "Cartes_2"]
    assert sensitive_tables("select 1 -- from cartes\nfrom produits", words) == []


def test_state_reads_only_new_lines(tmp_path):
    log, state_file = tmp_path / "slow.log", tmp_path / "etat.json"
    log.write_text((LOGS / "mariadb-slow.log").read_text())

    def alerts():
        result, state = watch_log(log, state_file=state_file)
        db_watch.save_state(state_file, state)
        return len(result.alerts)

    assert (alerts(), alerts()) == (3, 0)
    with log.open("a") as fh:
        fh.write((LOGS / "mariadb-slow.log").read_text())
    assert alerts() == 3
    log.write_text("")           # rotation
    assert alerts() == 0


def test_cli_and_options(tmp_path, capsys):
    log, events = str(LOGS / "mariadb-slow.log"), tmp_path / "ev.json"
    assert main(["surveiller-base", log, "--evenements", str(events), "--fail-on", "critique"]) == 1
    assert len(events.read_text(encoding="utf-8").splitlines()) == 3
    assert main(["surveiller-base", log, "--autoriser", "web@127.0.0.1=02:00-03:00", "--fail-on", "elevee"]) == 0
    for bad in (["--nuit", "25:00-1"], ["--autoriser", "web"], ["--fuseau", "Mars/Base"], ["--seuil", "0"]):
        assert main(["surveiller-base", log, *bad]) == 2
    capsys.readouterr()
    (tmp_path / "vide.log").write_text("autre format\n")
    assert main(["surveiller-base", str(tmp_path / "vide.log")]) == 0
    assert "Aucune requête reconnue" in capsys.readouterr().out


# ---------------------------------------------------------------------- Wazuh

def wazuh_match(event: dict):
    """Reproduit la logique des regles (champs + if_sid). Ne remplace pas wazuh-logtest."""
    best = None
    matched: set[str] = set()
    for rule in ET.parse(ROOT / "integrations/wazuh/cybershield_rules.xml").iter("rule"):
        parent = rule.findtext("if_sid")
        if (parent is None or parent in matched) and all(
                re.search(f.text, str(event.get(f.get("name").split(".")[1], ""))) for f in rule.iter("field")):
            matched.add(rule.get("id"))
            best = (rule.get("id"), rule.get("level"))
    return best


def wazuh_samples():
    lines = (ROOT / "integrations/wazuh/essais.tsv").read_text(encoding="utf-8").splitlines()
    return [line.split("\t") for line in lines]


def test_wazuh_samples_match_rules():
    for rule, level, event in wazuh_samples():
        assert wazuh_match(json.loads(event)["cybershield"]) == (rule, level)


def test_real_events_match_wazuh_rules():
    result, _ = watch_log(LOGS / "mariadb-slow.log")
    assert [wazuh_match(a.to_event())[0] for a in result.alerts] == ["100113", "100113", "100114"]


@pytest.mark.skipif(not shutil.which("bash"), reason="bash absent")
@pytest.mark.parametrize("broken", [False, True])
def test_wazuh_script(tmp_path, broken):
    """Verifie le script avec un faux wazuh-logtest : succes, echec et retour a l'etat d'avant."""
    (tmp_path / "bin").mkdir()
    rules = tmp_path / "etc" / "rules"
    rules.mkdir(parents=True)
    answers = {e: (r, "1" if broken else n) for r, n, e in wazuh_samples()}
    (tmp_path / "answers.json").write_text(json.dumps(answers), encoding="utf-8")
    fake = tmp_path / "bin" / "wazuh-logtest"
    fake.write_text("#!/usr/bin/env python3\nimport json,sys\n"
                    f"r,n=json.load(open({str(tmp_path / 'answers.json')!r}))[sys.stdin.readline().rstrip()]\n"
                    "print(f\"**Phase 3: Completed filtering (rules).\\n\\tid: '{r}'\\n\\tlevel: '{n}'\",file=sys.stderr)\n")
    fake.chmod(0o755)
    done = subprocess.run(["bash", str(ROOT / "integrations/wazuh/tester_regles.sh")], capture_output=True, text=True,
                          env={**os.environ, "WAZUH_HOME": str(tmp_path)})
    assert done.returncode == (1 if broken else 0), done.stdout
    assert (rules / "cybershield_rules.xml").exists() is not broken
