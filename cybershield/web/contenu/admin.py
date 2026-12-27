from django import forms
from django.contrib import admin, messages
from django.http import HttpResponseNotAllowed
from django.shortcuts import redirect
from django.urls import path
from django.utils.html import format_html

from .models import Article, Image, Membre, Projet
from .veille import importer


class ContenuForm(forms.ModelForm):
    nouvelle_image = forms.FileField(label="image", required=False, help_text="JPEG, PNG ou WebP, 6 Mo maximum.",
                                     widget=forms.ClearableFileInput(attrs={"accept": "image/jpeg,image/png,image/webp"}))
    retirer_image = forms.BooleanField(label="retirer l'image actuelle", required=False)

    class Meta:
        widgets = {"titre": forms.TextInput(attrs={"style": "width:min(610px,100%)"}), "resume": forms.Textarea(attrs={"rows": 3, "cols": 90}),
                   "texte": forms.Textarea(attrs={"rows": 22, "cols": 100})}

    def clean(self):
        data = super().clean()
        if data.get("nouvelle_image") and not data.get("image_alt"):
            self.add_error("image_alt", "Décrivez l'image en quelques mots.")
        if data.get("nouvelle_image") and not self.errors:
            try:
                self.image_prete = Image.depuis(data["nouvelle_image"])
            except forms.ValidationError as erreur:
                self.add_error("nouvelle_image", erreur)
        return data

    def save(self, commit=True):
        if getattr(self, "image_prete", None):
            self.instance.image = self.image_prete
        elif self.cleaned_data.get("retirer_image"):
            self.instance.image = None
        return super().save(commit)


class ContenuAdmin(admin.ModelAdmin):
    form = ContenuForm
    date_hierarchy = "date"
    search_fields = ["titre", "resume", "texte"]
    readonly_fields = ["apercu_image"]
    actions = ["publier", "retirer"]
    list_per_page = 40

    @admin.display(description="image actuelle")
    def apercu_image(self, obj):
        return format_html('<img src="{}" alt="" style="max-width:320px;height:auto">', obj.image.get_absolute_url()) \
            if obj and obj.image else "Aucune"

    @admin.display(description="en ligne", boolean=True)
    def en_ligne(self, obj):
        return obj.visible

    @admin.action(description="Publier la sélection")
    def publier(self, request, queryset):
        self.message_user(request, f"{queryset.update(publie=True)} élément(s) publié(s).", messages.SUCCESS)

    @admin.action(description="Retirer du site (repasser en brouillon)")
    def retirer(self, request, queryset):
        self.message_user(request, f"{queryset.update(publie=False)} élément(s) retiré(s).", messages.SUCCESS)


@admin.register(Article)
class ArticleAdmin(ContenuAdmin):
    list_display = ["titre", "categorie", "date", "en_ligne", "a_la_une"]
    list_filter = ["publie", "categorie", "date"]
    change_list_template = "admin/articles.html"
    fieldsets = [
        (None, {"fields": ["titre", "categorie", "resume", "texte"]}),
        ("Publication", {"fields": ["publie", "date", "a_la_une"]}),
        ("Liens", {"fields": ["code_url", "source_nom", "source_url"]}),
        ("Image", {"fields": ["nouvelle_image", "image_alt", "apercu_image", "retirer_image"]}),
        ("Adresse de la page", {"fields": ["slug"], "classes": ["collapse"]}),
    ]

    def get_urls(self):
        return [path("veille/", self.admin_site.admin_view(self.chercher), name="contenu_veille")] + super().get_urls()

    def chercher(self, request):
        if request.method != "POST" or not self.has_add_permission(request):
            return HttpResponseNotAllowed(["POST"])
        ajoutes, erreurs = importer()
        if ajoutes:
            self.message_user(request, f"{ajoutes} brouillon(s) ajouté(s). Rien n'est publié : écrivez votre résumé, "
                                       "puis cochez « publié ».", messages.SUCCESS)
        elif not erreurs:
            self.message_user(request, "Rien de nouveau dans les sources officielles.", messages.INFO)
        for erreur in erreurs:
            self.message_user(request, erreur, messages.WARNING)
        return redirect("admin:contenu_article_changelist")


@admin.register(Projet)
class ProjetAdmin(ContenuAdmin):
    list_display = ["titre", "statut", "ordre", "en_ligne"]
    list_editable = ["ordre"]
    list_filter = ["publie", "statut"]
    fieldsets = [
        (None, {"fields": ["titre", "statut", "resume", "outils", "texte"]}),
        ("Liens", {"fields": ["code_url", "demo_url"]}),
        ("Publication", {"fields": ["publie", "date", "ordre"]}),
        ("Image", {"fields": ["nouvelle_image", "image_alt", "apercu_image", "retirer_image"]}),
        ("Adresse de la page", {"fields": ["slug"], "classes": ["collapse"]}),
    ]


@admin.register(Membre)
class MembreAdmin(admin.ModelAdmin):
    list_display = ["nom", "role", "ordre", "publie"]
    list_editable = ["ordre", "publie"]
