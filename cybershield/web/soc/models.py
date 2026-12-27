import hashlib
import secrets
from datetime import timedelta

from django.conf import settings
from django.db import models
from django.urls import reverse
from django.utils import timezone


class Source(models.Model):
    """Un outil autorise a envoyer des alertes. Le jeton n'est jamais garde, seulement son empreinte."""
    class Type(models.TextChoices):
        WAZUH = "wazuh", "Wazuh"
        SPLUNK = "splunk", "Splunk"
        AUTRE = "autre", "Autre SIEM ou script"

    nom = models.CharField("nom", max_length=60, unique=True)
    type = models.CharField("outil", max_length=10, choices=Type.choices, default=Type.WAZUH)
    empreinte = models.CharField(max_length=64, unique=True, editable=False)
    active = models.BooleanField("active", default=True)
    derniere_alerte = models.DateTimeField("dernière alerte", null=True, blank=True, editable=False)
    cree = models.DateTimeField("créée le", auto_now_add=True)

    class Meta:
        verbose_name = "source d'alertes"
        verbose_name_plural = "sources d'alertes"
        ordering = ["nom"]

    def __str__(self):
        return self.nom

    @staticmethod
    def calcule(jeton: str) -> str:
        return hashlib.sha256(jeton.encode()).hexdigest()   # jeton aleatoire de 256 bits : pas besoin de sel

    def nouveau_jeton(self) -> str:
        jeton = secrets.token_urlsafe(32)
        self.empreinte = self.calcule(jeton)
        return jeton


class Alerte(models.Model):
    class Gravite(models.IntegerChoices):
        FAIBLE = 1, "Faible"
        MOYENNE = 2, "Moyenne"
        ELEVEE = 3, "Élevée"
        CRITIQUE = 4, "Critique"

    class Statut(models.TextChoices):
        NOUVELLE = "nouvelle", "Nouvelle"
        EN_COURS = "en_cours", "En cours"
        RESOLUE = "resolue", "Résolue"
        FAUX_POSITIF = "faux_positif", "Fausse alerte"

    source = models.ForeignKey(Source, verbose_name="source", on_delete=models.CASCADE, related_name="alertes")
    reference = models.CharField("référence", max_length=120)
    recue = models.DateTimeField("reçue", default=timezone.now, db_index=True)
    gravite = models.PositiveSmallIntegerField("gravité", choices=Gravite.choices, db_index=True)
    titre = models.CharField("titre", max_length=250)
    regle = models.CharField("règle", max_length=80, blank=True)
    machine = models.CharField("machine", max_length=120, blank=True)
    mitre = models.CharField("MITRE ATT&CK", max_length=120, blank=True)
    details = models.JSONField("détails", default=dict, blank=True)
    statut = models.CharField("statut", max_length=12, choices=Statut.choices, default=Statut.NOUVELLE, db_index=True)
    note = models.TextField("note d'analyse", blank=True)
    traitee_par = models.ForeignKey(settings.AUTH_USER_MODEL, verbose_name="traitée par", null=True, blank=True,
                                    on_delete=models.SET_NULL)

    class Meta:
        verbose_name = "alerte"
        ordering = ["-recue", "-pk"]
        constraints = [models.UniqueConstraint(fields=["source", "reference"], name="alerte_unique")]

    def __str__(self):
        return self.titre

    def get_absolute_url(self):
        return reverse("alerte", args=[self.pk])

    @property
    def niveau(self) -> str:
        return ["", "faible", "moyenne", "elevee", "critique"][self.gravite]

    @classmethod
    def nettoyer(cls) -> None:
        """Supprime les alertes anciennes et garde un nombre raisonnable de lignes."""
        cls.objects.filter(recue__lt=timezone.now() - timedelta(days=settings.ALERTES_JOURS)).delete()
        limite = cls.objects.values_list("pk", flat=True).order_by("-pk")[settings.ALERTES_MAX:settings.ALERTES_MAX + 1]
        for pk in list(limite):
            cls.objects.filter(pk__lte=pk).delete()
