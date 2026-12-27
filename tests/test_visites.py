"""Compteur de visites et rapport quotidien."""

import json
import shutil
import subprocess
from datetime import datetime, timedelta, timezone as tz
from pathlib import Path

import pytest

pytest.importorskip("django")

from django.contrib.auth.models import User
from django.test import Client
from django.utils import timezone

from cybershield.web.visites import compteur, views
from cybershield.web.visites.models import Connexion, Jour, Page, Passage

pytestmark = pytest.mark.django_db
FIREFOX, IPHONE = "Mozilla/5.0 (X11; Linux) Firefox/140", "Mozilla/5.0 (iPhone) Safari/605"
JETON = "x" * 48


@pytest.fixture(autouse=True)
def limites():
    views.mauvais_jetons.passages.clear()


def voir(chemin="/", ua=FIREFOX, ip="198.51.100.7", **k):
    return Client().get(chemin, headers={"User-Agent": ua, **k}, REMOTE_ADDR=ip)


def test_visiteurs_uniques_et_pages():
    for _ in range(3):
        voir()
    voir("/actualites/")
    voir(ua=IPHONE)
    voir(ip="198.51.100.8")
    j = Jour.objects.get()
    assert (j.visiteurs, j.pages) == (3, 6)
    assert dict(Page.objects.values_list("chemin", "vues")) == {"/": 5, "/actualites/": 1}


def test_non_comptes(client):
    for ua in ("Googlebot/2.1", "curl/8", "", "WhatsApp/2.24", "python-requests/2", "Mozilla/5.0 HeadlessChrome/1"):
        voir(ua=ua)
    for chemin in ("/health", "/n-existe-pas", "/gestion/", "/soc/alertes/", "/static/site.css", "/api/visites/"):
        voir(chemin)
    voir(**{"Sec-Purpose": "prefetch"})
    Client().head("/", headers={"User-Agent": FIREFOX})
    client.force_login(User.objects.create_user("membre", "", "x"))
    client.get("/", headers={"User-Agent": FIREFOX})
    assert not Jour.objects.exists()


def test_aucune_adresse_gardee():
    voir()
    contenu = str([list(m.objects.values()) for m in (Jour, Page, Passage)])
    assert "198.51" not in contenu and "Firefox" not in contenu


def test_nettoyage_et_nouvelle_empreinte(monkeypatch):
    voir()
    avant = Passage.objects.get().empreinte
    jour = timezone.localdate()
    for d in (1, 2):
        monkeypatch.setattr(compteur.timezone, "localdate", lambda *a, d=d: jour + timedelta(days=d))
        voir()
    assert Passage.objects.count() == 2 and not Passage.objects.filter(empreinte=avant).exists()
    assert Jour.objects.count() == 3


def test_panne_du_compteur_invisible(monkeypatch):
    monkeypatch.setattr(compteur, "compter", lambda r: 1 / 0)
    assert voir().status_code == 200


def lire(jeton=JETON, suite=""):
    return Client().get("/api/visites/" + suite, headers={"Authorization": f"Bearer {jeton}"})


def test_rapport(settings):
    assert lire().status_code == 404                     # pas configure
    settings.VISITES_JETON = JETON
    assert lire("mauvais").status_code == 401 and lire("é").status_code == 401
    hier = timezone.localdate() - timedelta(days=1)
    Jour.objects.create(jour=hier, visiteurs=12, pages=40)
    Jour.objects.create(jour=hier - timedelta(days=1), visiteurs=9, pages=20)
    Page.objects.create(jour=hier, chemin="/", vues=30)
    r = lire()
    assert r.json() == {"jour": f"{hier:%d/%m/%Y}", "visiteurs": 12, "pages": 40, "veille": {"visiteurs": 9, "pages": 20},
                        "semaine": {"visites": 21, "pages": 60}, "pages_vues": [{"page": "/", "vues": 30}], "equipe": []}
    assert "no-store" in r.headers["Cache-Control"]
    voir()
    assert lire(suite="?jour=aujourdhui").json()["visiteurs"] == 1
    assert [lire("faux").status_code for _ in range(19)][-1] == 429


def test_membres_connectes(settings):
    settings.VISITES_JETON = JETON
    User.objects.create_superuser("chef", "", "Un-long-secret-2026")
    for _ in range(2):
        Client().post("/gestion/login/", {"username": "chef", "password": "Un-long-secret-2026"})
    assert Connexion.objects.count() == 1
    assert lire(suite="?jour=aujourdhui").json()["equipe"][0]["membre"] == "chef"


def test_alerte_immediate(settings, monkeypatch):
    recus = []
    monkeypatch.setattr(compteur.threading, "Thread", lambda target, args, daemon: type("T", (), {"start": lambda s: target(*args)})())
    monkeypatch.setattr(compteur.requests, "post", lambda url, json, **k: recus.append((url, json, k)) or type("R", (), {"status_code": 302}))
    settings.VISITES_JETON = JETON
    voir()                                               # pas d'adresse : pas d'alerte
    settings.VISITES_ALERTE = "https://exemple.com/x"
    voir(ip="198.51.100.20")                             # autre site que Google : refuse
    assert not recus
    settings.VISITES_ALERTE = "https://script.google.com/macros/s/abc/exec"
    for _ in range(3):
        voir("/projets/", ua=IPHONE, Referer="https://www.linkedin.com/feed/?secret=1")
    voir(ip="198.51.100.9", Referer="http://testserver/")
    (url, un, k), (_, deux, _) = recus
    assert un == {"jeton": JETON, "visiteurs": 3, "page": "/projets/", "appareil": "téléphone", "origine": "www.linkedin.com"}
    assert deux["origine"] == "" and deux["appareil"] == "ordinateur" and k["allow_redirects"] is False

    def panne(*a, **k):
        raise compteur.requests.ConnectionError("https://script.google.com/macros/s/abc/exec")
    monkeypatch.setattr(compteur.requests, "post", panne)
    assert voir(ip="198.51.100.10").status_code == 200


def test_jour_de_djibouti(monkeypatch):
    monkeypatch.setattr(timezone, "now", lambda: datetime(2026, 12, 31, 21, 30, tzinfo=tz.utc))    # 00 h 30 a Djibouti
    voir()
    assert str(Jour.objects.get().jour) == "2027-01-01"


@pytest.mark.skipif(not shutil.which("node"), reason="node absent")
def test_script_google():
    code = (Path(__file__).resolve().parent.parent / "integrations/rapport-visites/rapport-visites.gs").read_text(encoding="utf-8")
    code = code.replace("WHATSAPP_NUMERO = ''", "WHATSAPP_NUMERO = '25377000000'").replace("WHATSAPP_CLE = ''", "WHATSAPP_CLE = '1'")
    donnees = {"jour": "26/12/2026", "visiteurs": 12, "pages": 40, "veille": {"visiteurs": 9, "pages": 20}, "semaine": {"visites": 21, "pages": 60},
               "pages_vues": [{"page": "/", "vues": 30}], "equipe": [{"membre": "chef", "heure": "09:12"}]}
    faux = """
let heure=1e12;Date.now=()=>heure;const M={};const S={rep:[],mails:[],urls:[],pauses:0,prog:[]};let suite=[];
const chaine=n=>new Proxy({},{get:(_,p)=>(...a)=>{S.prog.push([p,...a]);return chaine()}});
globalThis.ScriptApp={getProjectTriggers:()=>[],newTrigger:n=>{S.prog.push(n);return chaine()}};
globalThis.ContentService={createTextOutput:t=>t};globalThis.LockService={getScriptLock:()=>({tryLock:()=>true,releaseLock:()=>{}})};
globalThis.PropertiesService={getScriptProperties:()=>({getProperty:k=>M[k]??null,setProperty:(k,v)=>{M[k]=v}})};
globalThis.Utilities={sleep:()=>S.pauses++};
globalThis.MailApp={sendEmail:(...a)=>S.mails.push(a.length>1?{subject:a[1],body:a[2]}:a[0])};
globalThis.UrlFetchApp={fetch:u=>{S.urls.push(u);if(u.includes("callmebot"))return{getResponseCode:()=>200};const c=suite.shift()??200;
 if(c==="panne")throw new Error("delai");return{getResponseCode:()=>c,getContentText:()=>JSON.stringify(D)}}};
"""
    fin = """
suite=[503,"panne"];installer();suite=[401];rapportDuMatin();suite=[503,503,503,503];rapportDuMatin();rapportDuMatin();
const p=o=>S.rep.push(doPost({postData:{contents:typeof o=="string"?o:JSON.stringify(o)}}));const v={jeton:JETON,visiteurs:4,page:"/",appareil:"ordinateur",origine:""};
p("{");p("null");p({...v,jeton:"faux"});p(v);p(v);heure+=16*60000;p(v);console.log(JSON.stringify(S));"""
    s = json.loads(subprocess.run(["node", "-e", f"const D={json.dumps(donnees)};{faux}{code}{fin}"], capture_output=True, text=True, check=True).stdout)
    assert s["rep"] == ["illisible", "refuse", "refuse", "ok", "pause", "ok"]
    essai, refuse, muet, matin, alerte, _ = s["mails"]
    assert "nouveau visiteur (4 aujourd'hui)" in alerte["subject"] and "lien direct" in alerte["body"]
    assert essai["subject"] == "Cyber Shield 253 : Essai : 12 visiteurs le 26/12/2026" and "+3 par rapport" in essai["body"]
    assert "chef à 09:12" in essai["body"] and "/ : 30" in essai["body"]
    assert "Jeton refusé" in refuse["body"] and "ne répond pas" in muet["body"] and "Essai" not in matin["subject"]
    assert ["inTimezone", "Africa/Djibouti"] in s["prog"] and s["pauses"] == 5
    whatsapp = [u for u in s["urls"] if "callmebot" in u]
    assert len(whatsapp) == 4 and "chef" not in whatsapp[0]
