import functools
import json
import random
from datetime import timedelta

from django.core.paginator import Paginator
from django.db import IntegrityError, transaction
from django.db.models import Count
from django.http import Http404, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_http_methods, require_POST, require_safe

from ..securite import Limite, adresse_client
from .formats import FormatInconnu, lire
from .models import Alerte, Source

TAILLE_MAX = 256 * 1024
par_source = Limite(120, 60)
mauvais_jetons = Limite(20, 15 * 60)


def equipe_seulement(vue):
    """Pour un visiteur, la console n'existe pas : une redirection montrerait l'adresse de l'administration."""
    @functools.wraps(vue)
    def controle(request, *args, **kwargs):
        if not (request.user.is_active and request.user.is_staff):
            raise Http404
        return vue(request, *args, **kwargs)
    return controle


@require_safe
def presentation(request):
    return render(request, "soc.html")


# ----------------------------------------------------------- reception

def _refus(message, code):
    return JsonResponse({"erreur": message}, status=code)


@csrf_exempt            # pas de cookie ici : l'acces se fait par jeton
@require_POST
def reception(request, jeton=""):
    """Recoit une alerte. Jeton dans l'en-tete Authorization, ou dans l'adresse pour Splunk."""
    ip = adresse_client(request)
    if mauvais_jetons.bloque(ip):
        return _refus("trop d'essais", 429)
    entete = request.headers.get("Authorization", "")
    dans_adresse = bool(jeton)
    jeton = jeton or (entete[7:].strip() if entete.startswith("Bearer ") else "")
    source = Source.objects.filter(empreinte=Source.calcule(jeton), active=True).first() if jeton else None
    if source is None or (dans_adresse and source.type != Source.Type.SPLUNK):
        mauvais_jetons.ajoute(ip)
        return _refus("jeton refusé", 401)
    if par_source.depasse(str(source.pk)):
        return _refus("trop d'alertes : 120 par minute au maximum", 429)
    try:
        if int(request.headers.get("Content-Length") or 0) > TAILLE_MAX:
            return _refus("alerte trop volumineuse", 413)
        alerte = lire(source.type, json.loads(request.body))
    except FormatInconnu as erreur:
        return _refus(str(erreur), 400)
    except (ValueError, RecursionError):
        return _refus("JSON illisible", 400)
    try:
        with transaction.atomic():
            objet = Alerte.objects.create(source=source, **alerte)
    except IntegrityError:
        return JsonResponse({"etat": "déjà reçue"})
    Source.objects.filter(pk=source.pk).update(derniere_alerte=timezone.now())
    if random.random() < 0.02:
        Alerte.nettoyer()
    return JsonResponse({"etat": "reçue", "id": objet.pk}, status=201)


# ------------------------------------------------ tableau de bord prive

@equipe_seulement
@require_safe
def tableau(request):
    depuis = timezone.now() - timedelta(hours=24)
    alertes = Alerte.objects.select_related("source")
    filtres = {c: request.GET.get(c, "") for c in ("statut", "gravite", "source")}
    if filtres["statut"] in Alerte.Statut.values:
        alertes = alertes.filter(statut=filtres["statut"])
    for champ in ("gravite", "source"):
        if filtres[champ].isdigit():
            alertes = alertes.filter(**{champ: int(filtres[champ])})
        else:
            filtres[champ] = ""
    comptes = dict(Alerte.objects.filter(recue__gte=depuis).values_list("gravite").annotate(n=Count("pk")))
    return render(request, "alertes.html", {
        "page": Paginator(alertes, 50).get_page(request.GET.get("page")), "filtres": filtres,
        "comptes": [(label, comptes.get(valeur, 0), ["", "faible", "moyenne", "elevee", "critique"][valeur])
                    for valeur, label in reversed(Alerte.Gravite.choices)],
        "a_traiter": Alerte.objects.filter(statut=Alerte.Statut.NOUVELLE).count(),
        "sources": Source.objects.all(), "statuts": Alerte.Statut.choices, "gravites": Alerte.Gravite.choices,
        "dernier": Alerte.objects.values_list("pk", flat=True).order_by("-pk").first() or 0})


@equipe_seulement
@require_safe
def dernier(request):
    return JsonResponse({"dernier": Alerte.objects.values_list("pk", flat=True).order_by("-pk").first() or 0})


@equipe_seulement
@require_http_methods(["GET", "HEAD", "POST"])
def detail(request, pk):
    alerte = get_object_or_404(Alerte.objects.select_related("source", "traitee_par"), pk=pk)
    if request.method == "POST":
        if request.POST.get("statut") in Alerte.Statut.values:
            alerte.statut = request.POST["statut"]
            alerte.note = request.POST.get("note", "")[:5000]
            alerte.traitee_par = request.user
            alerte.save(update_fields=["statut", "note", "traitee_par"])
        return redirect(alerte)
    return render(request, "alerte.html", {"alerte": alerte, "statuts": Alerte.Statut.choices,
                                           "details": json.dumps(alerte.details, ensure_ascii=False, indent=2)})
