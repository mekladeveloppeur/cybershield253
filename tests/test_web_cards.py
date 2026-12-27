"""Tests de la page /cartes : confidentialite, et accord entre le JavaScript et le Python."""

import json
import random
import shutil
import subprocess
from pathlib import Path

import pytest

pytest.importorskip("django")

from cybershield.card_data.detector import detect, redact
from cybershield.card_data.scanner import scan_cards
from cybershield.web.audit import views as web

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "cybershield" / "web" / "static" / "cartes.js"
DEMO = ROOT / "examples" / "donnees-carte-demo"
node = pytest.mark.skipif(not shutil.which("node"), reason="node absent")


def run_js(code, data):
    done = subprocess.run(["node", "-e", f"const c=require({json.dumps(str(SCRIPT))});"
                           "const d=JSON.parse(require('fs').readFileSync(0,'utf8'));"
                           f"console.log(JSON.stringify({code}))"],
                          input=json.dumps(data), capture_output=True, text=True, check=True, encoding="utf-8")
    return json.loads(done.stdout)


@pytest.mark.django_db
def test_page_cannot_send_data(client):
    page = client.get("/cartes")
    policy = page.headers["Content-Security-Policy"]
    assert page.status_code == 200 and "connect-src 'none'" in policy and "form-action 'none'" in policy
    html = page.content.decode()
    assert "<form" not in html and html.count("la nuit</td>") == 3
    script = SCRIPT.read_text(encoding="utf-8")
    assert not any(word in script for word in ("fetch(", "XMLHttpRequest", "sendBeacon", "WebSocket", "innerHTML"))
    assert client.get("/static/cartes.js").status_code == 200
    assert 'href="/cartes"' in client.get("/").content.decode()


def test_forged_address_does_not_bypass_limit(client, monkeypatch):
    maximum = web.audits_par_heure.maximum
    for on_render in (False, True):
        web.audits_par_heure.passages.clear()
        monkeypatch.setenv("RENDER", "true") if on_render else monkeypatch.delenv("RENDER", raising=False)
        real = {"CF-Connecting-IP": "198.51.100.7"} if on_render else {}
        codes = [client.post("/scan", data={"mode": "x"}, headers={"X-Forwarded-For": f"203.0.113.{i}", **real}).status_code
                 for i in range(maximum + 1)]
        assert codes == [400] * maximum + [429]


@node
def test_javascript_agrees_with_python():
    rng = random.Random(253)
    parts = ["4111111111111111", "5555 5555 5555 4444", "3782-822463-10005", "4111111111111112", "411111******1111",
             "cvv=123", '"cvc": "4567"', "code de sécurité: 999", "carte", "ref", "montant=15000", "2026-12-27 10:42:09",
             "%B4111111111111111^TEST/X^29121010000?", ";4111111111111111=29121010000?", "tel 77 00 00 00", ".5", "é",
             "cybershield:ignore", "4222222222222", "6011111111111117", "30569309025904", "a", "=", "0000000000000000"]
    lines = [rng.choice(["", " ", ", ", ";"]).join(rng.choice(parts) for _ in range(rng.randint(1, 5))) for _ in range(4000)]
    lines += ["".join(rng.choice("0123456789 -=.") for _ in range(40)) for _ in range(4000)]
    lines += (DEMO / "paiements.log").read_text(encoding="utf-8").splitlines()
    got = run_js("d.map(l=>{const h=c.detect(l);return [h.map(x=>[x.kind,x.start,x.end,x.masked,x.severity,x.brand]),c.redact(l,h)]})", lines)
    found = 0
    for line, (hits, masked) in zip(lines, got):
        expected = detect(line)
        found += len(expected)
        assert hits == [[h.kind, h.start, h.end, h.masked, h.severity, h.brand] for h in expected], line
        assert masked == redact(line, expected), line
    assert found > 1000


@node
@pytest.mark.parametrize("name", ["paiements.log", "export-clients.csv", "application-propre.log"])
def test_javascript_whole_file(name):
    result = run_js("c.analyse(d)", (DEMO / name).read_text(encoding="utf-8"))
    expected = scan_cards(DEMO / name).findings
    assert sorted((f["line"], f["kind"], f["severity"], f["masked"]) for f in result["findings"]) == \
        sorted((f.line, f.kind, f.severity, f.masked) for f in expected)
    assert "4111111111111111" not in result["masked"] and "cvv=123" not in result["masked"]
