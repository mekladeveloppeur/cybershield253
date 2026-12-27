import hmac
from datetime import timedelta

from django.conf import settings
from django.db.models import Sum
from django.http import Http404, JsonResponse
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_safe

from ..securite import Limite, adresse_client
from .models import Connexion, Jour, Page

mauvais_jetons = Limite(20, 15 * 60)


def resume(jour) -> dict:
    total = lambda j: Jour.objects.filter(jour=j).values("visiteurs", "pages").first() or {"visiteurs": 0, "pages": 0}
    semaine = Jour.objects.filter(jour__gt=jour - timedelta(days=7), jour__lte=jour).aggregate(v=Sum("visiteurs"), p=Sum("pages"))
    return {"jour": f"{jour:%d/%m/%Y}", **total(jour), "veille": total(jour - timedelta(days=1)),
            "semaine": {"visites": semaine["v"] or 0, "pages": semaine["p"] or 0},
            "pages_vues": [{"page": p.chemin, "vues": p.vues} for p in Page.objects.filter(jour=jour).order_by("-vues", "chemin")[:10]],
            "equipe": [{"membre": c.membre.get_full_name() or c.membre.get_username(), "heure": f"{timezone.localtime(c.derniere):%H:%M}"}
                       for c in Connexion.objects.filter(jour=jour).select_related("membre")]}


@never_cache
@require_safe
def rapport_visites(request):
    """Lu une fois par jour par le script Google. Sans VISITES_JETON, la page n'existe pas."""
    if len(settings.VISITES_JETON) < 20:
        raise Http404
    ip = adresse_client(request)
    if mauvais_jetons.bloque(ip):
        return JsonResponse({"erreur": "trop d'essais"}, status=429)
    recu = request.headers.get("Authorization", "").removeprefix("Bearer ").strip()
    if not hmac.compare_digest(recu.encode(), settings.VISITES_JETON.encode()):
        mauvais_jetons.ajoute(ip)
        return JsonResponse({"erreur": "jeton refusé"}, status=401)
    aujourdhui = timezone.localdate()
    return JsonResponse(resume(aujourdhui if request.GET.get("jour") == "aujourdhui" else aujourdhui - timedelta(days=1)))
