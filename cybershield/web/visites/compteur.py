"""
Compte les visites sans cookie et sans garder d'adresse IP.

L'adresse et le navigateur servent a calculer une empreinte avec la cle secrete du site et la date du jour.
Elle change donc chaque jour et disparait apres deux jours. Les robots et l'equipe connectee ne sont pas comptes.
"""

import hashlib
import hmac
import logging
import re
import threading
from datetime import timedelta
from urllib.parse import urlsplit

import requests
from django.conf import settings
from django.db import transaction
from django.db.models import F
from django.utils import timezone

from ..securite import adresse_client
from .models import Connexion, Jour, Page, Passage

journal = logging.getLogger(__name__)
PAGES = {"accueil", "actualites", "article", "projets", "projet", "equipe", "audit", "cartes", "imprimantes", "domaine", "console", "rancon", "soc", "rapport"}
ROBOTS = re.compile(r"(?<!cu)bot|crawl|spider|slurp|preview|monitor|uptime|curl|wget|python|httpx|headless|facebookexternal|"
                    r"^whatsapp|telegram|discord|go-http|java/|axios|node|scan|^$", re.I)


def a_compter(request, response) -> bool:
    page = getattr(request.resolver_match, "url_name", None)
    return (request.method == "GET" and response.status_code == 200 and page in PAGES
            and "prefetch" not in request.headers.get("Sec-Purpose", "")
            and not ROBOTS.search(request.headers.get("User-Agent", ""))
            and not (hasattr(request, "user") and request.user.is_authenticated))


def empreinte(request, jour) -> str:
    texte = f"{jour}|{adresse_client(request)}|{request.headers.get('User-Agent', '')}"
    return hmac.new(settings.SECRET_KEY.encode(), texte.encode(), hashlib.sha256).hexdigest()[:32]


def details(request, page: str, visiteurs: int) -> dict:
    """Ce que l'alerte contient : jamais l'adresse IP ni le navigateur exact."""
    origine = (urlsplit(request.headers.get("Referer", "")).hostname or "")[:80]
    mobile = re.search(r"mobi|android|iphone|ipad", request.headers.get("User-Agent", ""), re.I)
    return {"jeton": settings.VISITES_JETON, "visiteurs": visiteurs, "page": page,
            "appareil": "téléphone" if mobile else "ordinateur",
            "origine": "" if origine == request.get_host().split(":")[0] else origine}


def envoyer(donnees: dict) -> None:
    try:        # Google repond par une redirection une fois le script execute
        code = requests.post(settings.VISITES_ALERTE, json=donnees, timeout=30, allow_redirects=False).status_code
        if code not in (200, 302):
            journal.warning("alerte de visite refusee par Google : %s", code)
    except requests.RequestException as erreur:
        journal.warning("alerte de visite non envoyee : %s", type(erreur).__name__)     # sans l'adresse du script


def prevenir(donnees: dict) -> None:
    if len(settings.VISITES_JETON) >= 20 and settings.VISITES_ALERTE.startswith("https://script.google.com/"):
        threading.Thread(target=envoyer, args=(donnees,), daemon=True).start()          # le visiteur n'attend pas


def compter(request) -> None:
    jour = timezone.localdate()
    page = "/rapport/" if request.resolver_match.url_name == "rapport" else request.path[:200]   # pas d'adresse privee
    with transaction.atomic():
        _, nouveau_jour = Jour.objects.get_or_create(jour=jour)
        _, nouveau = Passage.objects.get_or_create(jour=jour, empreinte=empreinte(request, jour))
        Jour.objects.filter(jour=jour).update(pages=F("pages") + 1, visiteurs=F("visiteurs") + int(nouveau))
        Page.objects.get_or_create(jour=jour, chemin=page)
        Page.objects.filter(jour=jour, chemin=page).update(vues=F("vues") + 1)
        if nouveau_jour:
            Passage.objects.filter(jour__lt=jour - timedelta(days=1)).delete()
            Page.objects.filter(jour__lt=jour - timedelta(days=90)).delete()
            Connexion.objects.filter(jour__lt=jour - timedelta(days=90)).delete()
    if nouveau:
        prevenir(details(request, page, Jour.objects.get(jour=jour).visiteurs))


class VisitesMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        try:
            if a_compter(request, response):
                compter(request)
        except Exception:       # un compteur en panne ne doit jamais bloquer le site
            journal.exception("visite non comptee")
        return response


def noter_connexion(sender, request, user, **kwargs):
    if user.is_staff:
        maintenant = timezone.now()
        try:
            with transaction.atomic():
                Connexion.objects.update_or_create(jour=timezone.localdate(maintenant), membre=user, defaults={"derniere": maintenant})
        except Exception:
            journal.exception("connexion non notee")
