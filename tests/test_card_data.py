"""Tests du module Donnees de carte. Uniquement des numeros de test publics."""

import csv
import gzip
import json
import random
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from cybershield.card_data.detector import (CVV, PAN, TRACK, card_brand, detect, is_card_number, luhn_ok,
                                            mask_pan, redact)
from cybershield.card_data.report import append_events, render_html, write_reports
from cybershield.card_data.scanner import scan_cards
from cybershield.cli import main

ROOT = Path(__file__).resolve().parent.parent
DEMO = ROOT / "examples" / "donnees-carte-demo"
VISA, MASTERCARD, AMEX = "4111111111111111", "5555555555554444", "378282246310005"
ALL_DEMO = [VISA, MASTERCARD, "5555 5555 5555 4444", "4242424242424242", AMEX]


def kinds(line):
    return [h.kind for h in detect(line)]


@pytest.mark.parametrize("number,valid", [(VISA, True), (MASTERCARD, True), (AMEX, True), ("4242424242424242", True),
                                          ("4111111111111112", False), ("1234567890123456", False)])
def test_luhn(number, valid):
    assert luhn_ok(number) is valid


@pytest.mark.parametrize("number,brand", [(VISA, "Visa"), (MASTERCARD, "Mastercard"), ("2223003122003222", "Mastercard"),
                                          (AMEX, "American Express"), ("6011111111111117", "Discover"),
                                          ("3530111333300000", "JCB"), ("30569309025904", "Diners Club"),
                                          ("6200000000000005", "UnionPay"), ("9999999999999995", "")])
def test_brand(number, brand):
    assert card_brand(number) == brand


def test_mask_keeps_first_six_and_last_four():
    assert mask_pan(VISA) == "411111******1111"
    assert mask_pan(AMEX) == "378282*****0005"


@pytest.mark.parametrize("line", [
    f"carte={VISA}", "carte 4111 1111 1111 1111", "carte 4111-1111-1111-1111", "amex 3782 822463 10005",
    f'{{"pan":"{VISA}"}}', f"2026-12-27 10:42:09 {VISA}", "10:42:09 4111 1111 1111 1111", f"fin {VISA}."])
def test_card_formats_are_found(line):
    assert kinds(line) == [PAN]


@pytest.mark.parametrize("line", [
    "commande 1234567890123456", "carte=411111******1111", "0000000000000000", "carte 4111-1111 1111-1111",
    f"empreinte a{VISA}b", f"reference 99{VISA}99", "550e8400-e29b-41d4-a716-446655440000",
    f"{VISA}  # cybershield:ignore", "2026-12-27 10:42:09.123 tel +253 77 00 00 00", ""])
def test_other_numbers_are_ignored(line):
    assert detect(line) == []


@pytest.mark.parametrize("line", ["cvv=123", 'CVV2: "456"', '{"cvc":"789"}', "code de sécurité : 1234",
                                  "security_code => 321", "cryptogramme=999"])
def test_cvv_is_critical_even_without_card(line):
    hits = detect(line)
    assert [h.kind for h in hits] == [CVV] and hits[0].severity == "CRITIQUE"


@pytest.mark.parametrize("line", ["code postal 1234", "cvv=12345", "cvv requis", "cvv=***", "acvv=123"])
def test_not_a_cvv(line):
    assert detect(line) == []


def test_magnetic_track_is_reported_once():
    for line in (f"%B{VISA}^TEST/CLIENT^29121010000000000?", f";{VISA}=29121010000000000?"):
        assert kinds(line) == [TRACK]
        assert VISA not in redact(line, detect(line))


def test_context_changes_severity():
    assert detect(f"carte={VISA}")[0].severity == "ELEVEE"
    assert detect(f"ref={VISA}")[0].severity == "MOYENNE"


def test_redact_line():
    line = f"carte={VISA} cvv=123 montant=1500"
    assert redact(line, detect(line)) == "carte=411111******1111 cvv=[SUPPRIME] montant=1500"


def test_repr_never_shows_full_number():
    assert VISA not in repr(detect(f"carte={VISA}"))


def test_random_numbers_rarely_match():
    """Luhn seul laisse passer 1 numero sur 10 ; avec le reseau, le taux doit rester bien plus bas."""
    rng = random.Random(253)
    numbers = ["".join(rng.choice("0123456789") for _ in range(16)) for _ in range(20000)]
    assert 0.08 < sum(map(luhn_ok, numbers)) / len(numbers) < 0.12
    assert sum(map(is_card_number, numbers)) / len(numbers) < 0.03


def test_demo_folder():
    result = scan_cards(DEMO)
    assert result.count("kind") == {PAN: 4, CVV: 4}
    assert result.unique_cards == 4 and result.files_scanned == 3 and not result.skipped
    assert not [f for f in result.findings if f.file == "application-propre.log"]
    assert all(f.test_card and f.severity == "ELEVEE" for f in result.findings if f.kind == PAN)


def test_csv_cvv_column(tmp_path):
    (tmp_path / "a.csv").write_text('nom,cvv,ville\n"Ali, Omar",123,Obock\n"x",12345,y\nz,,123\n', encoding="utf-8")
    result = scan_cards(tmp_path, tmp_path / "copie")
    assert [(f.kind, f.line) for f in result.findings] == [(CVV, 2)]
    assert '"Ali, Omar",[SUPPRIME],Obock' in (tmp_path / "copie" / "a.csv").read_text(encoding="utf-8")


def test_reports_events_and_copies_never_leak(tmp_path):
    result = scan_cards(DEMO, tmp_path / "copies")
    write_reports(result, tmp_path / "rapports", ["html", "json", "csv"])
    append_events(result, tmp_path / "ev.json")
    files = [p for p in tmp_path.rglob("*") if p.is_file()]
    assert len(files) == 7
    for path in files:
        content = path.read_text(encoding="utf-8")
        assert not [n for n in ALL_DEMO if n in content], path
    assert scan_cards(tmp_path / "copies").findings == []


def test_originals_are_untouched(tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    raw = f"carte={VISA}\r\n".encode() + b"octet invalide \xff\xfe fin\n"
    (source / "a.log").write_bytes(raw)
    scan_cards(source, source / "masque")
    assert (source / "a.log").read_bytes() == raw
    assert (source / "masque" / "a.log").read_bytes() == raw.replace(VISA.encode(), b"411111******1111")
    assert len(scan_cards(source, source / "masque").findings) == 1   # les copies ne sont pas reanalysees


def test_copy_folder_must_differ(tmp_path):
    (tmp_path / "src").mkdir()
    for bad in (tmp_path / "src", tmp_path):
        with pytest.raises(ValueError):
            scan_cards(tmp_path / "src", bad)


def test_gzip_and_skipped_files(tmp_path):
    with gzip.open(tmp_path / "vieux.log.gz", "wt") as fh:
        fh.write(f"carte={VISA}\n")
    (tmp_path / "photo.png").write_bytes(b"\x89PNG")
    (tmp_path / "binaire.dat").write_bytes(b"\x00\x01")
    (tmp_path / "casse.gz").write_bytes(b"pas un gzip")
    result = scan_cards(tmp_path)
    assert [f.file for f in result.findings] == ["vieux.log.gz"]
    assert {name for name, _ in result.skipped} == {"photo.png", "binaire.dat", "casse.gz"}


def test_gzip_bomb_is_stopped(tmp_path):
    with gzip.open(tmp_path / "bombe.gz", "wt") as fh:
        for _ in range(3000):
            fh.write("a" * 1000 + "\n")
    result = scan_cards(tmp_path, max_mb=1)
    assert result.lines_scanned < 1100 and "trop volumineux" in result.skipped[0][1]


def test_card_number_in_file_name_is_masked(tmp_path):
    (tmp_path / f"client-{VISA}.log").write_text("cvv=123\n")
    result = scan_cards(tmp_path)
    assert result.findings[0].file == "client-411111******1111.log"


def test_html_and_csv_are_safe(tmp_path):
    (tmp_path / "=1+1<b>.log").write_text(f"carte={VISA}\n")
    result = scan_cards(tmp_path)
    assert "<b>.log" not in render_html(result)
    with write_reports(result, tmp_path / "r", ["csv"])["csv"].open(encoding="utf-8-sig") as fh:
        assert list(csv.reader(fh, delimiter=";"))[1][3].startswith("'=")


def test_events_match_wazuh_rules(tmp_path):
    append_events(scan_cards(DEMO), tmp_path / "ev.json")
    events = [json.loads(x)["cybershield"] for x in (tmp_path / "ev.json").read_text(encoding="utf-8").splitlines()]
    assert {e["type"] for e in events} == {PAN, CVV}
    rules = [r for r in ET.parse(ROOT / "integrations/wazuh/cybershield_rules.xml").iter("rule") if int(r.get("id")) < 100110]
    fields = {f.get("name").split(".")[1] for r in rules for f in r.iter("field")}
    assert fields == {"module", "type", "gravite"} and all(fields <= set(e) for e in events)


def test_cli(tmp_path, capsys):
    out = str(tmp_path / "r")
    assert main(["cartes", str(DEMO), "-o", out]) == 0
    assert main(["cartes", str(DEMO), "-o", out, "--fail-on", "critique", "-q"]) == 1
    assert main(["cartes", str(DEMO / "application-propre.log"), "-o", out, "--fail-on", "moyenne"]) == 0
    assert not [n for n in ALL_DEMO if n in capsys.readouterr().out]
    assert main(["cartes", str(tmp_path / "absent"), "-o", out]) == 2
    assert main(["cartes", str(DEMO), "-o", out, "--format", "pdf"]) == 2
