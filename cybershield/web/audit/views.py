"""Audit d'un projet logiciel et page des donnees de carte."""

import hashlib
import json
import secrets
import shutil
import tempfile
import threading
import time
from functools import lru_cache
from pathlib import Path

from django.conf import settings
from django.http import Http404, HttpResponse, JsonResponse
from django.shortcuts import redirect, render
from django.template.loader import render_to_string
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_http_methods, require_POST, require_safe

from cybershield import __version__
from cybershield.card_data.db_watch import LABELS, watch_log
from cybershield.console import programme as console_terminal
from cybershield.domaine.controle import NOTICE as AVIS_DOMAINE
from cybershield.domaine.controle import controler, nettoyer
from cybershield.domaine.reseau import Panne
from cybershield.printers import programme
from cybershield.printers.report import LABELS as IMPRIMANTES_GRAVITES
from cybershield.printers.scanner import RULES
from cybershield.supply_chain.audit import AuditOptions, run_audit
from cybershield.supply_chain.report import render_html

from ..securite import Limite, adresse_client
from ..sources import SourceError, clone_repo, extract_zip, save_manifests

DEMO = "Projet de démonstration"
DUREE_RAPPORT = 24 * 3600
OCCUPE = "Le service est très sollicité, réessayez dans une minute."
audits_par_heure = Limite(15, 3600)
domaines_par_heure = Limite(20, 3600)

_rapports: dict[str, dict] = {}           # en memoire : un seul processus
_verrou = threading.Lock()
_places = threading.BoundedSemaphore(2)
_places_domaine = threading.BoundedSemaphore(3)      # laisse des fils libres pour le reste du site
_domaines: dict[str, tuple] = {}          # resultat garde 10 minutes en memoire, jamais ecrit
_demarrage = time.time()


def _page(request, erreur="", code=200):
    return render(request, "audit.html", {"erreur": erreur}, status=code)


def _garder(resultat, label) -> str:
    rid = secrets.token_urlsafe(12)
    with _verrou:
        limite = time.time() - DUREE_RAPPORT
        for vieux in [r for r, v in _rapports.items() if v["date"] < limite]:
            del _rapports[vieux]
        _rapports[rid] = {"date": time.time(), "label": label, "html": render_html(resultat),
                          "json": resultat.to_dict(), "sbom": resultat.sbom}
    return rid


def _auditer(dossier, nom):
    if not _places.acquire(timeout=120):
        raise SourceError(OCCUPE)
    try:
        resultat = run_audit(dossier, AuditOptions())
    finally:
        _places.release()
    resultat.project = nom.replace("/", "-")
    return resultat


@require_safe
def page(request):
    return _page(request)


@require_safe
def demo(request):
    with _verrou:
        recent = next((r for r, v in _rapports.items() if v["label"] == DEMO and time.time() - v["date"] < 3600), None)
    if not recent:
        try:
            recent = _garder(_auditer(settings.EXAMPLES / "projet-demo-vulnerable", "projet-demo-vulnerable"), DEMO)
        except SourceError as erreur:
            return _page(request, str(erreur), 503)
    return redirect("rapport", rid=recent)


@csrf_exempt            # action publique, sans compte : un onglet ouvert depuis longtemps doit marcher
@require_POST
def scan(request):
    if int(request.headers.get("Content-Length") or 0) > settings.MAX_ENVOI:
        return _page(request, "Fichier trop volumineux (limite 25 Mo). Envoyez plutôt le lien du dépôt.", 413)
    if audits_par_heure.depasse(adresse_client(request)):
        return _page(request, "Limite atteinte : 15 audits par heure. Réessayez plus tard.", 429)
    mode, travail = request.POST.get("mode", "repo"), Path(tempfile.mkdtemp(prefix="cs253-"))
    try:
        if mode == "repo":
            dossier, label = clone_repo(request.POST.get("repo_url", ""), travail)
        elif mode == "zip":
            envoi = request.FILES.get("archive")
            if not envoi:
                raise SourceError("Choisissez une archive .zip à envoyer.")
            archive, extrait = travail / "upload.zip", travail / "src"
            with archive.open("wb") as sortie:
                shutil.copyfileobj(envoi, sortie)
            extrait.mkdir()
            dossier, label = extract_zip(archive, extrait), Path(envoi.name).stem
            archive.unlink(missing_ok=True)
        elif mode == "files":
            dest = travail / "manifests"
            dest.mkdir()
            dossier, label = save_manifests(request.FILES.getlist("manifests"), dest), "Fichiers de dépendances"
        else:
            raise SourceError("Mode d'audit inconnu.")
        return redirect("rapport", rid=_garder(_auditer(dossier, label), label))
    except SourceError as erreur:
        return _page(request, str(erreur), 400)
    finally:
        shutil.rmtree(travail, ignore_errors=True)      # le code audite est supprime immediatement


def _rapport(rid):
    donnees = _rapports.get(rid)
    if not donnees:
        raise Http404
    return donnees


@require_safe
def rapport(request, rid):
    donnees = _rapport(rid)
    barre = render_to_string("report_bar.html", {"rid": rid, "label": donnees["label"]})
    return HttpResponse(donnees["html"].replace("<body>", "<body>\n" + barre, 1))


def _fichier(contenu, nom):
    return HttpResponse(json.dumps(contenu, indent=2, ensure_ascii=False), content_type="application/json",
                        headers={"Content-Disposition": f'attachment; filename="{nom}"'})


@require_safe
def rapport_json(request, rid):
    return _fichier(_rapport(rid)["json"], f"cybershield-{rid}.json")


@require_safe
def rapport_sbom(request, rid):
    return _fichier(_rapport(rid)["sbom"], f"sbom-{rid}.cdx.json")


@require_safe
def cartes(request):
    """Le texte du visiteur est analyse dans son navigateur, jamais ici."""
    exemple = (settings.EXAMPLES / "donnees-carte-demo" / "paiements.log").read_text(encoding="utf-8")
    resultat, _ = watch_log(settings.EXAMPLES / "journaux-base-demo" / "mariadb-slow.log")
    return render(request, "cartes.html", {"exemple": exemple,
                                           "alertes": [(a, LABELS[a.kind]) for a in resultat.alerts]})


@lru_cache(maxsize=1)
def _programme() -> tuple[bytes, str]:
    contenu = programme.build()
    return contenu, hashlib.sha256(contenu).hexdigest()


@require_safe
def imprimantes(request):
    """Le controle se fait chez le visiteur : le serveur ne contacte jamais une imprimante."""
    regles = [(IMPRIMANTES_GRAVITES[r[0]], r[2], r[3]) for r in RULES.values()]
    return render(request, "imprimantes.html", {"regles": regles, "fichier": programme.FILE_NAME, "empreinte": _programme()[1],
                                                "depot": "https://github.com/mekladeveloppeur/cybershield253"})


@require_safe
def imprimantes_programme(request):
    return HttpResponse(_programme()[0], content_type="application/octet-stream", headers={
        "Content-Disposition": f'attachment; filename="{programme.FILE_NAME}"', "X-Content-Type-Options": "nosniff"})


@csrf_exempt            # action publique, sans compte
@require_http_methods(["GET", "HEAD", "POST"])
def domaine(request):
    """Lit des informations publiques sur le domaine demande. Les adresses privees sont refusees par le module."""
    def page_domaine(erreur="", code=200, r=None, saisie=""):
        return render(request, "domaine.html", {"erreur": erreur, "r": r, "saisie": saisie, "avis": AVIS_DOMAINE}, status=code)
    if request.method != "POST":
        return page_domaine()
    saisie = request.POST.get("domaine", "")[:300]
    try:
        nom = nettoyer(saisie)
    except ValueError as erreur:
        return page_domaine(str(erreur), 400, saisie=saisie)
    with _verrou:
        for vieux in [n for n, (date, _) in _domaines.items() if time.time() - date > 600]:
            del _domaines[vieux]
        garde = _domaines.get(nom)
    if garde:
        return page_domaine(r=garde[1], saisie=nom)
    if domaines_par_heure.depasse(adresse_client(request)):
        return page_domaine("Limite atteinte : 20 contrôles par heure. Réessayez plus tard.", 429, saisie=nom)
    if not _places_domaine.acquire(timeout=20):
        return page_domaine(OCCUPE, 503, saisie=nom)
    try:
        resultat = controler(nom)
    except ValueError as erreur:
        return page_domaine(str(erreur), 400, saisie=nom)
    except Panne:
        return page_domaine("Le DNS ne répond pas pour ce domaine. Réessayez dans une minute.", 503, saisie=nom)
    finally:
        _places_domaine.release()
    if resultat.note != "?":
        with _verrou:
            _domaines[nom] = (time.time(), resultat)
    return page_domaine(r=resultat, saisie=nom)


@lru_cache(maxsize=1)
def _console() -> tuple[bytes, str]:
    contenu = console_terminal.construire()
    return contenu, hashlib.sha256(contenu).hexdigest()


@require_safe
def console(request):
    return render(request, "console.html", {"fichier": console_terminal.NOM_FICHIER, "empreinte": _console()[1],
                                            "depot": "https://github.com/mekladeveloppeur/cybershield253"})


@require_safe
def rancon(request):
    return render(request, "rancon.html", {"fichier": console_terminal.NOM_FICHIER, "empreinte": _console()[1],
                                           "depot": "https://github.com/mekladeveloppeur/cybershield253"})


@require_safe
def console_programme(request):
    return HttpResponse(_console()[0], content_type="application/octet-stream", headers={
        "Content-Disposition": f'attachment; filename="{console_terminal.NOM_FICHIER}"', "X-Content-Type-Options": "nosniff"})


@require_safe
def health(request):
    return JsonResponse({"status": "ok", "version": __version__, "uptime_s": int(time.time() - _demarrage),
                         "base": "temporaire" if settings.BASE_TEMPORAIRE else "permanente"})
