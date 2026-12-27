import os

from django.contrib.auth import get_user_model
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError
from django.core.management.base import BaseCommand
from django.utils import timezone
from django_otp.plugins.otp_static.models import StaticDevice
from django_otp.plugins.otp_totp.models import TOTPDevice


class Command(BaseCommand):
    help = "Cree le premier administrateur depuis ADMIN_UTILISATEUR et ADMIN_MOT_DE_PASSE. Ne modifie jamais un compte existant."

    def reinitialiser(self):
        """Telephone et codes de secours perdus : ADMIN_REINITIALISER_2FA=identifiant:AAAA-MM-JJ, valable ce jour-la."""
        nom, _, jour = os.environ.get("ADMIN_REINITIALISER_2FA", "").strip().rpartition(":")
        if nom and jour == timezone.localdate().isoformat():
            for modele in (TOTPDevice, StaticDevice):
                modele.objects.filter(user__username=nom).delete()
            self.stdout.write("Double authentification remise à zéro.")

    def handle(self, *args, **options):
        self.reinitialiser()
        nom, secret = os.environ.get("ADMIN_UTILISATEUR", "").strip(), os.environ.get("ADMIN_MOT_DE_PASSE", "")
        if not nom or not secret:
            return
        comptes = get_user_model().objects
        if comptes.filter(username=nom).exists():
            return
        try:
            validate_password(secret, get_user_model()(username=nom))
        except ValidationError as erreur:
            self.stderr.write("Administrateur non créé, mot de passe refusé : " + " ".join(erreur.messages))
            return
        comptes.create_superuser(nom, os.environ.get("ADMIN_EMAIL", ""), secret)
        self.stdout.write("Administrateur créé.")
