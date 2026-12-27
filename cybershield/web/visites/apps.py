from django.apps import AppConfig


class VisitesConfig(AppConfig):
    name = "cybershield.web.visites"
    label = "visites"
    verbose_name = "Visites"

    def ready(self):
        from django.contrib.auth.signals import user_logged_in

        from .compteur import noter_connexion
        user_logged_in.connect(noter_connexion, dispatch_uid="visites_connexion")
