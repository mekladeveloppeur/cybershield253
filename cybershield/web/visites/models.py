from django.conf import settings
from django.db import models


class Jour(models.Model):
    """Total d'une journee, a l'heure de Djibouti."""
    jour = models.DateField("jour", unique=True)
    visiteurs = models.PositiveIntegerField("visiteurs", default=0)
    pages = models.PositiveIntegerField("pages vues", default=0)

    class Meta:
        verbose_name = "visites du jour"
        verbose_name_plural = "visites par jour"
        ordering = ["-jour"]

    def __str__(self):
        return f"{self.jour:%d/%m/%Y}"


class Page(models.Model):
    jour = models.DateField("jour", db_index=True)
    chemin = models.CharField("page", max_length=200)
    vues = models.PositiveIntegerField("vues", default=0)

    class Meta:
        verbose_name = "page vue"
        verbose_name_plural = "pages vues"
        ordering = ["-jour", "-vues"]
        constraints = [models.UniqueConstraint(fields=["jour", "chemin"], name="page_par_jour")]

    def __str__(self):
        return self.chemin


class Passage(models.Model):
    """Empreinte anonyme qui evite de compter deux fois la meme personne. Effacee apres deux jours."""
    jour = models.DateField()
    empreinte = models.CharField(max_length=32)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["jour", "empreinte"], name="passage_par_jour")]


class Connexion(models.Model):
    """Un membre de l'equipe qui s'est connecte ce jour-la."""
    jour = models.DateField("jour", db_index=True)
    membre = models.ForeignKey(settings.AUTH_USER_MODEL, verbose_name="membre", on_delete=models.CASCADE)
    derniere = models.DateTimeField("dernière connexion")

    class Meta:
        verbose_name = "connexion de l'équipe"
        verbose_name_plural = "connexions de l'équipe"
        ordering = ["-derniere"]
        constraints = [models.UniqueConstraint(fields=["jour", "membre"], name="connexion_par_jour")]

    def __str__(self):
        return f"{self.membre} le {self.jour:%d/%m/%Y}"
