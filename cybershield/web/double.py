"""
Double authentification obligatoire pour les comptes d'administration.

Apres le mot de passe, il faut un code a 6 chiffres (application Google Authenticator, Aegis, etc.)
ou un code de secours a usage unique. Tant que le code n'est pas donne, aucune page n'est ouverte.
"""

import re
from base64 import b32encode

import qrcode
import qrcode.image.svg
from django.conf import settings
from django.contrib.auth.decorators import login_required
from django.db import transaction
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils.http import url_has_allowed_host_and_scheme
from django.utils.safestring import mark_safe
from django.views.decorators.cache import never_cache
from django.views.decorators.debug import sensitive_post_parameters
from django.views.decorators.http import require_http_methods
from django_otp import login as valider_session
from django_otp.plugins.otp_static.models import StaticDevice, StaticToken
from django_otp.plugins.otp_totp.models import TOTPDevice

CODES_SECOURS = 10


class DoubleAuthMiddleware:
    """Un compte d'administration sans second facteur ne voit que la page du code."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        utilisateur = request.user
        if utilisateur.is_authenticated and utilisateur.is_staff and not utilisateur.is_verified():
            page = reverse("double_auth")
            libres = (page, reverse("admin:logout"))
            if request.path not in libres and not request.path.startswith((settings.STATIC_URL, "/api/")):
                suite = request.get_full_path() if request.method == "GET" else ""
                request.session["apres_code"] = suite if suite.startswith((f"/{settings.ADMIN_CHEMIN}/", "/soc/")) else ""
                return redirect(page)
        return self.get_response(request)


def verifier(utilisateur, code: str):
    """Renvoie l'appareil qui accepte le code. django-otp ralentit les essais et refuse un code deja utilise."""
    code = re.sub(r"[\s-]", "", code).lower()
    modele = TOTPDevice if re.fullmatch(r"\d{6}", code) else StaticDevice if re.fullmatch(r"[a-z2-7]{8,16}", code) else None
    if modele is None:
        return None
    with transaction.atomic():
        for appareil in modele.objects.select_for_update().filter(user=utilisateur, confirmed=True):
            if appareil.verify_token(code):
                return appareil
    return None


def nouveaux_codes(utilisateur) -> list[str]:
    StaticDevice.objects.filter(user=utilisateur).delete()
    appareil = StaticDevice.objects.create(user=utilisateur, name="Codes de secours")
    codes = [StaticToken.random_token() for _ in range(CODES_SECOURS)]
    StaticToken.objects.bulk_create(StaticToken(device=appareil, token=c) for c in codes)
    return codes


def _suite(request) -> str:
    suite = request.session.pop("apres_code", "")
    return suite if suite and url_has_allowed_host_and_scheme(suite, allowed_hosts=None) else reverse("admin:index")


def _installation(request, erreur=""):
    """Le secret n'est montre qu'avant la confirmation, jamais apres."""
    appareil, _ = TOTPDevice.objects.get_or_create(user=request.user, confirmed=False, defaults={"name": "Téléphone"})
    image = qrcode.make(appareil.config_url, image_factory=qrcode.image.svg.SvgPathImage, box_size=10, border=2)
    cle = b32encode(appareil.bin_key).decode()
    return render(request, "double_auth.html", {"etape": "installer", "erreur": erreur,
                                                "qr": mark_safe(image.to_string(encoding="unicode")),
                                                "cle": " ".join(cle[i:i + 4] for i in range(0, len(cle), 4))})


@never_cache
@sensitive_post_parameters("code")
@login_required
@require_http_methods(["GET", "HEAD", "POST"])
def double_auth(request):
    utilisateur = request.user
    if not utilisateur.is_staff:
        return redirect("accueil")
    installe = TOTPDevice.objects.filter(user=utilisateur, confirmed=True).exists()
    code = request.POST.get("code", "") if request.method == "POST" else ""

    if not installe:
        if request.method != "POST":
            return _installation(request)
        appareil = TOTPDevice.objects.filter(user=utilisateur, confirmed=False).first()
        if appareil is None or not appareil.verify_token(re.sub(r"\s", "", code)):
            return _installation(request, "Code refusé. Vérifiez que l'heure du téléphone est automatique, puis attendez le code suivant.")
        appareil.confirmed = True
        appareil.save(update_fields=["confirmed"])
        valider_session(request, appareil)
        return render(request, "double_auth.html", {"etape": "codes", "codes": nouveaux_codes(utilisateur), "suite": _suite(request)})

    if request.method == "POST":
        appareil = verifier(utilisateur, code)
        if appareil is None:
            return render(request, "double_auth.html", {"etape": "gerer" if utilisateur.is_verified() else "code",
                                                        "erreur": "Code refusé ou déjà utilisé. Attendez le code suivant et réessayez."})
        action = request.POST.get("action") if utilisateur.is_verified() else ""
        if action == "codes":
            return render(request, "double_auth.html", {"etape": "codes", "codes": nouveaux_codes(utilisateur), "suite": _suite(request)})
        if action == "telephone":
            TOTPDevice.objects.filter(user=utilisateur).delete()
            StaticDevice.objects.filter(user=utilisateur).delete()
            return redirect("double_auth")
        valider_session(request, appareil)
        return redirect(_suite(request))
    return render(request, "double_auth.html", {
        "etape": "gerer" if utilisateur.is_verified() else "code",
        "restants": StaticToken.objects.filter(device__user=utilisateur).count()})
