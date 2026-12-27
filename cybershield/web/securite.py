"""En-tetes de securite, adresse du visiteur et limites d'utilisation."""

import os
import threading
import time
from collections import defaultdict, deque

from django.conf import settings
from django.http import HttpResponse

CSP = ("default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; script-src {script}; "
       "font-src 'self'; form-action 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'")
CSP_CARTES = ("default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
              "font-src 'self'; connect-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'")


class EntetesMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if request.path == "/health":       # sonde de Render : repond quel que soit l'en-tete Host
            from .audit.views import health
            return health(request)
        response = self.get_response(request)
        if request.path == "/cartes":       # le navigateur bloque tout envoi depuis cette page
            policy = CSP_CARTES
        elif request.path.startswith("/rapport/"):   # rapport autonome, avec son bouton d'impression
            policy = CSP.format(script="'self' 'unsafe-inline'")
        else:
            policy = CSP.format(script="'self'")
        response.headers.setdefault("Content-Security-Policy", policy)
        if request.path.startswith((f"/{settings.ADMIN_CHEMIN}/", "/soc/alertes/")):
            response.headers["X-Robots-Tag"] = "noindex, nofollow"      # jamais dans Google
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        return response


def adresse_client(request) -> str:
    """X-Forwarded-For n'est pas utilise : un visiteur peut l'inventer.
    Render passe par Cloudflare, qui ecrase CF-Connecting-IP avec la vraie adresse."""
    if os.environ.get("RENDER"):
        vraie = request.headers.get("CF-Connecting-IP", "").strip()
        if vraie:
            return vraie
    return request.META.get("REMOTE_ADDR") or "?"


class Limite:
    """Nombre maximal d'actions par cle sur une periode (en memoire, un seul processus)."""

    def __init__(self, maximum: int, periode: int):
        self.maximum, self.periode = maximum, periode
        self.passages: dict[str, deque] = defaultdict(deque)
        self.verrou = threading.Lock()

    def _recents(self, cle: str) -> deque:
        maintenant = time.monotonic()
        if len(self.passages) > 5000:
            for vieille in [k for k, v in self.passages.items() if not v or maintenant - v[-1] > self.periode]:
                del self.passages[vieille]
        file = self.passages[cle]
        while file and maintenant - file[0] > self.periode:
            file.popleft()
        return file

    def bloque(self, cle: str) -> bool:
        with self.verrou:
            return len(self._recents(cle)) >= self.maximum

    def ajoute(self, cle: str) -> None:
        with self.verrou:
            self._recents(cle).append(time.monotonic())

    def depasse(self, cle: str) -> bool:
        with self.verrou:
            file = self._recents(cle)
            if len(file) >= self.maximum:
                return True
            file.append(time.monotonic())
            return False


essais_connexion = Limite(8, 15 * 60)


class ConnexionMiddleware:
    """Bloque les essais de mot de passe repetes sur la page d'administration."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if request.method != "POST" or request.path != f"/{settings.ADMIN_CHEMIN}/login/":
            return self.get_response(request)
        ip = adresse_client(request)
        if essais_connexion.bloque(ip):
            return HttpResponse("Trop d'essais. Réessayez dans 15 minutes.", status=429,
                                content_type="text/plain; charset=utf-8")
        response = self.get_response(request)
        if response.status_code == 200:      # formulaire reaffiche : mot de passe refuse
            essais_connexion.ajoute(ip)
        return response
