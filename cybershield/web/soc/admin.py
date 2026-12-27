from django.contrib import admin, messages
from django.utils.html import format_html

from .models import Alerte, Source


@admin.register(Source)
class SourceAdmin(admin.ModelAdmin):
    list_display = ["nom", "type", "active", "derniere_alerte"]
    readonly_fields = ["derniere_alerte", "cree"]
    actions = ["regenerer"]

    def _montrer(self, request, source, jeton):
        adresse = request.build_absolute_uri("/api/alertes/")
        if source.type == Source.Type.SPLUNK:
            corps = format_html("Adresse à coller dans le webhook Splunk : <code>{}{}/</code>", adresse, jeton)
        else:
            corps = format_html("Adresse : <code>{}</code> Jeton : <code>{}</code>", adresse, jeton)
        self.message_user(request, format_html("{} <strong>Copiez-le maintenant : il ne sera plus jamais affiché.</strong>",
                                               corps), messages.WARNING)

    def save_model(self, request, obj, form, change):
        jeton = None if change else obj.nouveau_jeton()
        super().save_model(request, obj, form, change)
        if jeton:
            self._montrer(request, obj, jeton)

    @admin.action(description="Créer un nouveau jeton (l'ancien ne marchera plus)")
    def regenerer(self, request, queryset):
        for source in queryset:
            jeton = source.nouveau_jeton()
            source.save()
            self._montrer(request, source, jeton)


@admin.register(Alerte)
class AlerteAdmin(admin.ModelAdmin):
    list_display = ["titre", "gravite", "source", "machine", "statut", "recue"]
    list_filter = ["statut", "gravite", "source", "recue"]
    search_fields = ["titre", "machine", "regle"]
    readonly_fields = [f.name for f in Alerte._meta.fields if f.name not in ("statut", "note")]

    def has_add_permission(self, request):
        return False
