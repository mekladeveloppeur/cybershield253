from django.core.paginator import Paginator
from django.http import Http404, HttpResponse
from django.shortcuts import get_object_or_404, render
from django.views.decorators.http import require_safe

from .models import Article, Image, Membre, Projet


@require_safe
def accueil(request):
    articles = list(Article.objects.en_ligne().select_related("image").order_by("-a_la_une", "-date")[:4])
    return render(request, "accueil.html", {"une": articles[0] if articles else None, "articles": articles[1:],
                                            "projets": Projet.objects.en_ligne().select_related("image")[:4]})


@require_safe
def actualites(request):
    articles = Article.objects.en_ligne().select_related("image")
    choix = request.GET.get("categorie", "")
    if choix in Article.Categorie.values:
        articles = articles.filter(categorie=choix)
    else:
        choix = ""
    page = Paginator(articles, 12).get_page(request.GET.get("page"))
    return render(request, "actualites.html", {"page": page, "choix": choix, "categories": Article.Categorie.choices})


def _element(request, modele, slug):
    """Un brouillon n'est visible que par une personne connectee a l'administration."""
    element = get_object_or_404(modele.objects.select_related("image"), slug=slug)
    if not element.visible and not (request.user.is_staff and request.user.is_verified()):
        raise Http404
    return element


@require_safe
def article(request, slug):
    element = _element(request, Article, slug)
    autres = Article.objects.en_ligne().exclude(pk=element.pk).select_related("image")[:3]
    return render(request, "article.html", {"article": element, "autres": autres})


@require_safe
def projets(request):
    return render(request, "projets.html", {"projets": Projet.objects.en_ligne().select_related("image")})


@require_safe
def projet(request, slug):
    return render(request, "projet.html", {"projet": _element(request, Projet, slug)})


@require_safe
def equipe(request):
    return render(request, "equipe.html", {"membres": Membre.objects.filter(publie=True)})


@require_safe
def image(request, pk):
    element = get_object_or_404(Image, pk=pk)
    return HttpResponse(bytes(element.donnees), content_type="image/webp",
                        headers={"Cache-Control": "public, max-age=604800, immutable"})


def page_expiree(request, reason=""):
    return render(request, "expiree.html", status=403)


def introuvable(request, exception=None):
    return render(request, "introuvable.html", status=404)
