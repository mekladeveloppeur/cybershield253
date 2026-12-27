import io
from functools import cached_property

import markdown
import nh3
from django.core.exceptions import ValidationError
from django.db import models
from django.urls import reverse
from django.utils import timezone
from django.utils.safestring import mark_safe
from django.utils.text import slugify

IMAGE_MAX = 6 * 1024 * 1024
BALISES = {"p", "br", "h2", "h3", "h4", "ul", "ol", "li", "strong", "em", "a", "code", "pre", "blockquote",
           "table", "thead", "tbody", "tr", "th", "td", "hr"}


def rendre(texte: str):
    """Markdown vers HTML, puis nettoyage : aucun script ni style ne peut passer."""
    html = markdown.markdown(texte, extensions=["fenced_code", "tables", "sane_lists"])
    html = html.replace("<h1>", "<h2>").replace("</h1>", "</h2>")
    return mark_safe(nh3.clean(html, tags=BALISES, attributes={"a": {"href", "title"}},
                               url_schemes={"http", "https", "mailto"}, link_rel="noopener nofollow"))


def slug_unique(modele, titre: str, pk=None) -> str:
    base = slugify(titre)[:70].strip("-") or "article"
    slug, n = base, 2
    while modele.objects.filter(slug=slug).exclude(pk=pk).exists():
        slug, n = f"{base}-{n}", n + 1
    return slug


class Image(models.Model):
    """Image gardee dans la base : le disque de Render est efface a chaque deploiement."""
    donnees = models.BinaryField(editable=False)
    largeur = models.PositiveIntegerField(editable=False)
    hauteur = models.PositiveIntegerField(editable=False)

    class Meta:
        verbose_name = "image"

    @classmethod
    def depuis(cls, fichier) -> "Image":
        from PIL import Image as Pillow, ImageOps
        if fichier.size > IMAGE_MAX:
            raise ValidationError("Image trop lourde (6 Mo maximum).")
        try:
            photo = Pillow.open(fichier, formats=("JPEG", "PNG", "WEBP"))
            if photo.width * photo.height > 40_000_000:
                raise ValidationError("Image trop grande (40 millions de pixels maximum).")
            photo = ImageOps.exif_transpose(photo).convert("RGB")
        except ValidationError:
            raise
        except Exception:
            raise ValidationError("Fichier refusé : envoyez une image JPEG, PNG ou WebP.") from None
        photo.thumbnail((1600, 1600))
        sortie = io.BytesIO()
        photo.save(sortie, "WEBP", quality=82)   # nouvel encodage : les metadonnees (GPS...) disparaissent
        return cls.objects.create(donnees=sortie.getvalue(), largeur=photo.width, hauteur=photo.height)

    def get_absolute_url(self):
        return reverse("image", args=[self.pk])


class EnLigne(models.QuerySet):
    def en_ligne(self):
        return self.filter(publie=True, date__lte=timezone.now())


class Base(models.Model):
    titre = models.CharField("titre", max_length=140)
    slug = models.SlugField("adresse", max_length=80, unique=True, blank=True,
                            help_text="Laisser vide : elle est créée à partir du titre.")
    resume = models.TextField("résumé", max_length=320, help_text="Une ou deux phrases, visibles dans la liste.")
    texte = models.TextField("texte", blank=True, help_text="Mise en forme : ## Titre, **gras**, - liste, [lien](https://...), "
                                                              "``` pour du code.")
    image = models.ForeignKey(Image, verbose_name="image", null=True, blank=True, on_delete=models.SET_NULL,
                              editable=False)
    image_alt = models.CharField("description de l'image", max_length=160, blank=True,
                                 help_text="Pour les personnes qui ne voient pas l'image.")
    publie = models.BooleanField("publié", default=False)
    date = models.DateTimeField("date de publication", default=timezone.now,
                                help_text="Une date future programme la publication.")
    modifie = models.DateTimeField("modifié le", auto_now=True)

    objects = EnLigne.as_manager()

    class Meta:
        abstract = True

    def __str__(self):
        return self.titre

    def save(self, *args, **kwargs):
        if not self.slug:
            self.slug = slug_unique(type(self), self.titre, self.pk)
        super().save(*args, **kwargs)

    @property
    def visible(self) -> bool:
        return self.publie and self.date <= timezone.now()

    @cached_property
    def html(self):
        return rendre(self.texte)


class Article(Base):
    class Categorie(models.TextChoices):
        VEILLE = "veille", "Veille"
        ALERTE = "alerte", "Alerte de sécurité"
        PROJET = "projet", "Projet"
        GUIDE = "guide", "Guide pratique"

    categorie = models.CharField("catégorie", max_length=10, choices=Categorie.choices, default=Categorie.VEILLE)
    source_nom = models.CharField("source", max_length=80, blank=True)
    source_url = models.URLField("lien de la source", max_length=400, blank=True)
    code_url = models.URLField("lien GitHub", max_length=300, blank=True, help_text="Le projet dont parle l'article.")
    a_la_une = models.BooleanField("à la une", default=False)

    class Meta:
        verbose_name = "actualité"
        verbose_name_plural = "actualités"
        ordering = ["-date"]

    def get_absolute_url(self):
        return reverse("article", args=[self.slug])


class Projet(Base):
    class Statut(models.TextChoices):
        IDEE = "idee", "Idée"
        EN_COURS = "en_cours", "En construction"
        DISPONIBLE = "disponible", "Disponible"

    statut = models.CharField("état", max_length=12, choices=Statut.choices, default=Statut.EN_COURS)
    outils = models.CharField("outils", max_length=200, blank=True, help_text="Séparés par des virgules : Wazuh, Splunk, Python")
    code_url = models.URLField("lien du code", blank=True)
    demo_url = models.URLField("lien de la démo", blank=True)
    ordre = models.PositiveSmallIntegerField("ordre", default=100, help_text="Le plus petit s'affiche en premier.")

    class Meta:
        verbose_name = "projet"
        ordering = ["ordre", "-date"]

    def get_absolute_url(self):
        return reverse("projet", args=[self.slug])

    @property
    def liste_outils(self):
        return [o.strip() for o in self.outils.split(",") if o.strip()]


class Membre(models.Model):
    """Presentation publique de l'equipe. Ce n'est pas un compte de connexion."""
    nom = models.CharField("nom ou pseudo", max_length=80, help_text="Avec l'accord de la personne.")
    role = models.CharField("rôle", max_length=80, help_text="Exemple : SOC niveau 1")
    presentation = models.TextField("présentation", max_length=240, blank=True)
    github_url = models.URLField("GitHub", blank=True)
    linkedin_url = models.URLField("LinkedIn", blank=True)
    publie = models.BooleanField("visible sur le site", default=False)
    ordre = models.PositiveSmallIntegerField("ordre", default=100)

    class Meta:
        verbose_name = "membre de l'équipe"
        verbose_name_plural = "membres de l'équipe"
        ordering = ["ordre", "nom"]

    def __str__(self):
        return self.nom

    @property
    def initiales(self) -> str:
        mots = self.nom.replace("_", " ").split()
        return "".join(m[0] for m in (mots[:1] + mots[-1:] if len(mots) > 1 else mots)).upper()
