from django.conf import settings
from django.contrib import admin
from django.urls import path

from .audit import views as audit
from .contenu import views as contenu
from .contenu.flux_rss import ActualitesFeed
from .double import StaticDevice, TOTPDevice, double_auth
from .soc import views as soc
from .visites.views import rapport_visites

admin.site.site_header = "Cyber Shield 253"
admin.site.site_title = "Cyber Shield 253"
admin.site.index_title = "Gérer le site"
for modele in (TOTPDevice, StaticDevice):      # les cles secretes ne doivent pas etre visibles dans l'administration
    if admin.site.is_registered(modele):
        admin.site.unregister(modele)

urlpatterns = [
    path("", contenu.accueil, name="accueil"),
    path("actualites/", contenu.actualites, name="actualites"),
    path("actualites/flux.xml", ActualitesFeed(), name="flux"),
    path("actualites/<slug:slug>/", contenu.article, name="article"),
    path("projets/", contenu.projets, name="projets"),
    path("projets/<slug:slug>/", contenu.projet, name="projet"),
    path("equipe/", contenu.equipe, name="equipe"),
    path("images/<int:pk>.webp", contenu.image, name="image"),

    path("audit/", audit.page, name="audit"),
    path("scan", audit.scan, name="scan"),
    path("demo", audit.demo, name="demo"),
    path("rapport/<str:rid>", audit.rapport, name="rapport"),
    path("rapport/<str:rid>/json", audit.rapport_json, name="rapport_json"),
    path("rapport/<str:rid>/sbom", audit.rapport_sbom, name="rapport_sbom"),
    path("cartes", audit.cartes, name="cartes"),
    path("imprimantes", audit.imprimantes, name="imprimantes"),
    path("imprimantes/telecharger", audit.imprimantes_programme, name="imprimantes_programme"),
    path("domaine", audit.domaine, name="domaine"),
    path("console", audit.console, name="console"),
    path("console/telecharger", audit.console_programme, name="console_programme"),
    path("bouclier-rancon", audit.rancon, name="rancon"),
    path("health", audit.health, name="health"),

    path("soc/", soc.presentation, name="soc"),
    path("soc/alertes/", soc.tableau, name="alertes"),
    path("soc/alertes/dernier", soc.dernier, name="alertes_dernier"),
    path("soc/alertes/<int:pk>/", soc.detail, name="alerte"),
    path("api/visites/", rapport_visites, name="rapport_visites"),
    path("api/alertes/", soc.reception, name="api_alertes"),
    path("api/alertes/<str:jeton>/", soc.reception, name="api_alertes_jeton"),

    path(f"{settings.ADMIN_CHEMIN}/double-authentification/", double_auth, name="double_auth"),
    path(f"{settings.ADMIN_CHEMIN}/", admin.site.urls),
]
handler404 = "cybershield.web.contenu.views.introuvable"
