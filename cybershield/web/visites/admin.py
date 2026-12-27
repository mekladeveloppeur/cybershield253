from django.contrib import admin

from .models import Connexion, Jour, Page


class LectureSeule(admin.ModelAdmin):
    list_per_page = 50
    list_display_links = None

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


@admin.register(Jour)
class JourAdmin(LectureSeule):
    list_display = ["jour", "visiteurs", "pages"]
    date_hierarchy = "jour"


@admin.register(Page)
class PageAdmin(LectureSeule):
    list_display = ["jour", "chemin", "vues"]
    date_hierarchy = "jour"


@admin.register(Connexion)
class ConnexionAdmin(LectureSeule):
    list_display = ["jour", "membre", "derniere"]
